# Changelog

All notable changes to ADhammer are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com); this project uses SemVer.

## [Unreleased]

## [1.8.0] — 2026-12-25 — new HTML report; evidence status in every report format; DCSync rights on the domain object; safe fix steps

### Added
- Every report format now shows the evidence status of each finding (Observed, Validated, Validation owed). Before, only JSON did. HTML also explains the three statuses above the findings. A new test compares HTML, Markdown, text, XLSX and NDJSON with JSON.
- `Report::to_html_with(&snapshot)` draws accounts, groups and computers with their own icons. `to_html()` has no object types and shows a neutral icon for all but computers.

### Changed
- The HTML report is new. It opens with the link that the most listed paths use and shows what cutting it would break and what would stay open. Below are the fixes as a list to search, filter, tick off and print, and every check as an open or closed gate. It has a dark and a light theme and works on a phone. It is still one file that loads nothing from the network, and its scripts are pinned by a content security policy. Scripts that read the old HTML need changes; use JSON for that.
- XLSX: the Findings sheet has a new last column, `evidence_status`. The columns before it keep their places.
- NDJSON: each finding object has a new `status` field with the same value as in JSON.

### Fixed
- Check notes in the HTML/JSON reports: the badSuccessor note printed a CVE number that does not exist (now CVE-2025-53779), and one note printed a sample account name and password (removed).
- The same notes were read against each check's code. Notes that described a different test than the one that runs are corrected (for example `A-CleartextSecret`, `P-BroadInTier0`, `P-Rbcd`), and fix steps now start with what to check and are in an order that does not stop a service or lock anyone out. Tests reject malformed CVE numbers and lab account names in these texts.
- `P-DcsyncPath` did not look at rights on the domain object itself, which is where DCSync is granted: an account with GenericAll, WriteDACL, WriteOwner, ownership, all extended rights or `Replicating Directory Changes All` there was not reported. It is now. Default holders (SYSTEM, the built-in administrators, domain controllers and, in a child domain, the forest root's Enterprise Admins) are not listed. Expect new findings on domains with a directory-sync account or Exchange. `attack dcshadow` now lists the principals that hold `Replicating Directory Changes All` directly.
- Control paths no longer count inherit-only ACEs, which apply to child objects and not to the object that carries them, and no longer list SYSTEM or the forest root's Enterprise Admins as attackers.
- Findings now print the same reviewed fix steps as the check notes. The older texts could stop a service when followed word for word, for example "Empty these groups" or a reset of the domain object's permissions to a template meant for administrators. The steps for AD CS, CA, policy and probe findings are rewritten in a safe order, and `enum esc-registry` prints them. Tests fail if a rule brings its own text.
- `A-AdminSdExclusion` printed the impact of the anonymous LDAP finding.

## [1.7.2] — 2026-12-23 — honest CLI-method counts + clap-introspecting drift guard; single-pass multi-source control-path Dijkstra

### Fixed
- README CLI-method counts were wrong and the drift test could not catch it: it string-matched a hand-maintained constant instead of the real clap surface. `attack` claimed 38 while the wired, non-hidden verb surface is 37; the method table was missing three shipped verbs (`enum esc8-epa`, `attack pre2k`, `creds pwquality`); the "CLI methods" total read 78 vs the real 79. The guard now introspects the live `Cli::command()` tree for both the attack count and the total, so the README can never silently drift from the wired surface again.

### Changed
- Control-path engine: `paths_to_tier0` is now a single multi-source Dijkstra — every Tier-0 node seeded at distance 0 in one heap, the reached Tier-0 carried along each relaxation — solving the whole graph in O(E + V·logV) instead of one backward pass per Tier-0 node, and reporting one cheapest path per principal to its nearest Tier-0 (d(s) in the path-engine model). The `scan`/`auto` "paths to Tier-0" figure now counts at-risk principals.

## [1.7.1] — 2026-12-22 — enum adcs anonymous-bind fix; lab-identifier scrub; ADCS/attack chains live-validated

### Fixed
- `enum adcs` now resolves the password like every other LDAP subcommand. An empty `--password` (secret supplied via `$ADHAMMER_PASSWORD` / `env:` / `@file:`) previously bound ANONYMOUSLY, so the Configuration-NC CA read failed with `noSuchObject` and reported zero enterprise CAs on a populated forest.

### Security
- Scrubbed two real lab identifiers that slipped the 1.6.3 pass: a krbtgt-key fragment used as a redaction-test input, and a real domain SID in a graph path test — both replaced with the synthetic conventions. (These were present since 1.7.0.)

### Changed
- `collector`: warn when a username is supplied but the resolved password is empty (silent anonymous bind).
- Validation ledger: `attack esc17`, `attack pre2k`, and `attack forge` promoted to live-validated against a Server 2025 lab DC — esc17 issued a dNSName-SAN server-auth cert via MS-ICPR; pre2k's AS-REQ with the derived default password returned a TGT on a real vulnerable account; forge's cert PKINIT-authenticated as Administrator and received a TGT.

## [1.7.0] — 2026-12-22 — AD CS ESC17/ESC12 + CA-side audit, password-quality, Exchange & SCCM, pre2k

### Added

- **ESC17 (enrollee-supplies-subject + Server-Authentication EKU).** Passive LDAP
  detection in the ADCS check (same template walk as ESC1/ESC9), plus
  `attack esc17` — a dNSName-SAN CSR enrolled via MS-ICPR for a server-auth
  certificate, enabling TLS-service impersonation (for example WSUS).
- **ESC12 (YubiHSM-backed CA key / shell-on-CA forge surface).** Surfaced by
  `enum esc` reading the CA `CSP\\Provider` over MS-RRP (Medium finding), plus
  `attack forge` — an offline forge that mints and CA-signs a certificate for any
  principal from a recovered CA cert+key (the post-host-compromise step).
- Both wired into the interactive wizard and guided mode; registry-ESC banners
  now include ESC12.
- **`attack pre2k`** — pre-Windows-2000 computer-account default-password check. For a
  caller-supplied list of computer names it derives the default password (lowercase
  sAMAccountName without `$`, truncated to 14) and tries a Kerberos AS-REQ as `NAME$`;
  a returned TGT proves the default password is still live. Reuses the existing
  asktgt primitive.
- **SCCM / MECM privilege audit** (`P-Sccm`). When Configuration Manager is deployed
  (the System Management container is present) it flags the site servers as Tier-0
  and, ESC5-style, flags a broad/low-privileged principal writable on the
  System Management container (rogue Management Point -> SCCM client takeover).
  Passive; builds the scored finding on top of the existing `enum sccm`.
- **On-prem Exchange privilege audit** (`P-Exchange`). Flags populated high-privilege
  Exchange groups (Organization Management, Exchange Windows Permissions, Exchange
  Trusted Subsystem) and "PrivExchange" — an Exchange group holding
  WriteDACL/WriteOwner/GenericAll on the domain head (→ DCSync). Passive; findings
  are evidence-backed (observed), no Exchange lab to live-fire against.
- **Offline password-quality audit** (`creds pwquality`). Strictly offline over an
  admin-supplied pwdump/secretsdump file: flags blank passwords, stored LM hashes
  and password reuse, and (with a user-supplied `--hibp` NTLM list, never
  downloaded) counts accounts whose NT hash appears in it. Reports only counts,
  account names and 8-char hash prefixes — never a full hash or cleartext.
- **Pre-publish leak scan.** `scripts/prepublish_leak_scan.py` fails the release
  (and CI) if a packaged crate carries a non-synthetic internal AD identifier —
  domain, private IP, NetBIOS host or NT:LM hash pair — with synthetic
  placeholders sanctioned in `.githooks/release-allowlist.txt`.

### Notes

- Built on 1.6.3 (correct age clock, scrubbed synthetic fixtures). No behaviour
  change to existing checks.

## [1.6.3] — 2026-12-22 — Correct age clock and scrub lab identifiers

### Security

- **Lab identifiers removed from the tree.** Source, tests, demos and this
  changelog carried a real lab domain and a few host addresses in test
  fixtures and comments. They are replaced with the synthetic `corp.local`
  and `192.0.2.0/24` (RFC 5737). The leak-prevention guard
  (`demos/Makefile`, `scripts/test_pre_commit_hook.sh`) now matches only
  shape patterns; any literal lab term lives solely in the gitignored
  `.githooks/leak-terms.local.txt` / `demos/.scrub-terms-local`.

### Fixed

- **Ages are measured from the scan time.** Nine checks compared timestamps
  with a date fixed in the source (18 May 2025), so every age fell further
  behind as time passed. By 22 December 2026 the gap was 583 days: an account
  had to be unused for 763 days before the 180-day check reported it, and
  `P-DefaultAdminActive` reported logons far older than its 30 days. Affected:
  `A-KrbtgtAge`, `P-DefaultAdminActive`, `P-DormantPrivileged`, `S-Inactive`,
  `S-LapsExpired`, `S-MachinePwAge`, `S-NeverLoggedOn`, `S-OldPassword` and
  `S-StaleComputers`. Scan again, since earlier reports may have missed these.
- **`S-NeverLoggedOn` reads `whenCreated`.** The attribute is a date string,
  and the check treated it as a number, so it never reported anything.

### Changed

- **MSRV raised to Rust 1.89.** `aes` 0.9 (the new `cipher` 0.5 generation,
  #35) requires rustc 1.89, and `cbc` 0.2 (AES-CBC) moves with it. See
  `docs/POLICY_MSRV.md`.
- **Dependencies.** RustCrypto cipher/digest bumps — aes 0.9, cbc 0.2,
  chacha20 0.10, rc4 0.2, des 0.9 (#35, #37, #38) and sha1 0.11 (#41) — plus
  quick-xml 0.42 (#42), with the affected call sites ported to the new APIs.

## [1.6.2] — Debian packaging for Kali Linux

Why this release matters: adhammer can now be built as a Debian package
straight from a tagged release, which Kali Linux asks for before it adds a
new tool. No new features in the binary.

### Added

- **`debian/` directory.** `dpkg-buildpackage -b -us -uc` builds an
  `adhammer` .deb with the binary, a man page (`adhammer man`) and
  bash/zsh/fish completions (`adhammer completions <shell>`). The build uses
  `cargo build --release --locked` with default features (rustls with
  bundled AWS-LC, no runtime OpenSSL); cmake and clang are build-only
  dependencies. See `debian/README.source`.

### Changed

- **Dependencies.** argon2 0.6, base64 0.23, clap_mangen 0.3 and a group of
  14 patch-level crate updates (#34, #36, #39, #43).
- **CI.** Pinned action bumps: deploy-pages 5.0.1, action-gh-release 3.0.4,
  setup-python 7.1.0, upload-artifact 7.0.2 (#23, #30, #32, #33).
- **Docs and site.** README describes the v1.6.1 features and the shipped
  Sigma rules; the project site got its redesign.

## [1.6.1] — 2026-11-19 — LDAP channel binding, NTLM bind, CBT=2 survival

Why this release matters: adhammer 1.6.0 could not bind against Active
Directory DCs with `LdapEnforceChannelBinding=2` — the simple_bind path
inside TLS was rejected with `LDAP_STRONG_AUTH_REQUIRED` (result 8), and the
tool had no NTLM path to retry with. 1.6.1 closes that survival gap and does
it transparently: the default `Collector::connect(&cfg)` behavior now tries
simple_bind first and, on CBT=2 rejection, automatically retries with
`sasl_ntlm_bind`, which ldap3 binds with the `tls-server-end-point` channel
binding token attached. No operator configuration required for the common
case. A new public `AuthMethod` enum + `Collector::connect_with_method`
entry point lets callers force Simple / NTLM / Kerberos / Auto explicitly.

### Added

- **T11 — hero demo GIF above the fold.** README now embeds
  `demos/site/assets/scan.gif` right before "From signal to evidence" so
  a visitor sees the shipped product output on first scroll. Prior post-
  ship audit flagged the gap as an INFO item; done now because landing-
  page impact is near-free.
- **`adhammer_collector::AuthMethod`** (`#[non_exhaustive]` enum, Default =
  `Auto`). The `Auto` variant implements the transparent CBT fallback; the
  three explicit variants (`Simple`, `Ntlm`, `Gssapi`) let operators pin the
  bind method for opsec or troubleshooting.
- **`Collector::connect_with_method(&cfg, AuthMethod)`** — new entry point.
  Existing `Collector::connect(&cfg)` is kept as a back-compat wrapper that
  calls `connect_with_method(&cfg, AuthMethod::Auto)`. All attack verbs that
  chain through `Collector::connect` inherit the new behavior for free.
- **`ntlm` feature on `adhammer-collector`** (default-on). Wires
  `ldap3/ntlm`, which pulls the pure-Rust `sspi` crate for the NTLMSSP
  exchange. Builds on Linux + Windows + macOS without pulling C deps.
- **`adhammer scan --auth-method <simple|ntlm|kerberos|auto>`** — pin the
  LDAP bind method from the CLI. Default `auto`. Primary use case: stealth
  with `--auth-method ntlm` to skip the simple_bind probe entirely on
  CBT=2 targets that log every rejected bind.
- **T8 — structured playbook recipes.** `adhammer --examples-json` emits
  the quickstart catalog as JSON (`[{name, description, steps:
  [{command}]}, ...]`) for tooling that walks the recipe catalog
  programmatically. The flat-text `--examples` output is unchanged; a
  drift-guard test pins the hand-coded `QUICKSTART` string to what the
  typed `Recipe`/`Step` model renders, so the two can never silently
  diverge.
- **T6 — XLSX report format.** `adhammer scan --format xlsx --out
  report.xlsx` (or `--out report.xlsx` with extension inference) writes a
  three-sheet workbook: `Summary` (counts + risk + severity breakdown),
  `Findings` (one row per finding with id/severity/category/title/
  affected/mitre/detail/impact/remediation + autofilter), `AttackPaths`
  (cost/principal/target/step_count). Native OOXML via `rust_xlsxwriter`
  (pure Rust; no Python/pandas/openpyxl runtime). `xlsx` requires
  `--out <path>` — refuses to dump a binary workbook to stdout.
- **T7 — NDJSON report format for SIEM ingestion.** `adhammer scan
  --format ndjson --out findings.ndjson` (or `.jsonl` / `.ndjson`
  extension inference). Emits one `scan.header` event with scan metadata
  followed by one `finding` event per finding, each terminated by `\n`.
  Every line is independently valid JSON so streaming parsers
  (Splunk HEC, Logstash, `jq -c`, `tail -f | parse`) can consume the
  stream without buffering.
- **T5 — Purple mode MVP (the overthrow wedge).** Three attack verbs
  gain a `--purple` flag that, after the attack succeeds, prints a
  defender-facing block with the Windows Event IDs generated, MITRE
  ATT&CK technique id, a reference to a shipped Sigma rule in
  `detections/`, and IOC / log-field pivot hints. Three attacks wired
  in the MVP:
    - `adhammer attack roast --purple` → Kerberoasting RC4 TGS-REQ
      (T1558.003, EventID 4769)
    - `adhammer attack dcsync --purple` → DRSUAPI replication from
      non-DC principal (T1003.006, EventID 4662 with DS-Replication-
      Get-Changes GUIDs)
    - `adhammer attack esc1 --purple` → ADCS cert request with SAN
      impersonation (T1649, EventIDs 4886/4887)
  Each detection points at a working Sigma YAML rule under
  `detections/{kerberos,dcerpc,adcs}/`; a drift-guard test
  (`purple::tests::sigma_rule_files_exist`) fails the build if a
  pointer breaks.
  No incumbent AD red-team tool in the Rust space emits detection
  telemetry alongside the attack — this is the defender-grade wedge
  that expands adhammer's buyer base to blue teams.
- **T2 — full S4U ccache persistence.** `attack rbcd` / `attack constrained`
  now write the final impersonation ticket to an MIT credential cache usable
  with `KRB5CCNAME` and downstream Kerberos tooling. Default output path:
  `{impersonate}-{spn-slug}.ccache`; override with `--out <path>`. Uses the
  same no-overwrite `write_secret_artifact` contract as `attack asktgt`, so
  prior attack evidence is preserved.
- **`adhammer_kerberos::rbcd_impersonate_ticket`** +
  **`rbcd_impersonate_by_hash_ticket`** + **`service_ticket_ccache`** — new
  public API that returns the full `ServiceTicket` from the S4U chain and
  serializes it to an MIT ccache. The existing `rbcd_impersonate` /
  `rbcd_impersonate_by_hash` entries are kept as thin wrappers that return
  the session etype for back-compat.

### Changed

- **`ADHAMMER_EXPERIMENTAL=1` gate removed from `attack rbcd` and
  `attack constrained`**, including the library-level defense-in-depth gate
  on `adhammer_kerberos::rbcd_impersonate*`. The chain is complete and the
  ticket is observably usable, so the experimental guard no longer serves a
  purpose. Operators who want to keep a run-only-when-flagged workflow can
  wrap the verb with their own env-var check at the shell layer.

### Fixed

- Hardened DCs with `LdapEnforceChannelBinding=2` would reject every
  authenticated bind on 1.6.0 and prior. Transparent Auto fallback makes
  this invisible for the common password-auth case.
- `attack rbcd` on 1.6.0 required `ADHAMMER_EXPERIMENTAL=1` and did not
  persist the impersonation ticket — operators got a proof-of-concept etype
  back but no usable ccache. Fixed: default run is first-class and writes a
  KRB5CCNAME-usable ccache to disk.

## [1.6.0] — defender-grade audit trail · pure-Rust Kerberos · baseline-diff reports

Why this release matters, in one paragraph: 1.6.0 is the release where
ADhammer's deliverable catches up with its collection. Engagement reports now
carry a hash-footer provenance line + tool-version attestation (so disputed
findings have a receipt), ship with a light/dark theme + print stylesheet (so
the PDF is a client deliverable, not a dev dump), and support
engagement-over-engagement **baseline-diff** keyed on `(id, affected_object)`
(so next quarter's assessment picks up where this quarter's left off). Under
the hood, PAC_CREDENTIAL_INFO AES128/256 decrypt now routes through
[kerbcore](https://crates.io/crates/kerbcore) instead of picky-krb — the
Phase-1 step toward a pure-Rust Kerberos stack with no managed-runtime
detection surface. The sibling [ms-pac-forge
0.2.0](https://crates.io/crates/ms-pac-forge) exposes the forge primitives
(Golden / Silver / Diamond / Sapphire) as a standalone crate for pure-Rust
Kerberos consumers.

**Experimental in 1.6.0**: `attack rbcd` and `attack constrained` run the full
S4U2Self + S4U2Proxy chain and return the final impersonation ticket's
enctype as proof the chain completed, but do NOT yet persist a usable ccache.
Full transport lands in a later 1.6.x release. The verbs refuse to run
unless `ADHAMMER_EXPERIMENTAL=1` is set, so nobody runs them against a
production estate expecting a drop-in TGS back.

**Security bump**: rustls 0.23.45 → 0.23.46 picks up fixes for
RUSTSEC-2026-0346/0347/0348/0349 (Debug secret leak, ECH outer-server
buffered-data leak, Brotli DoS, downgrade). None triggered in ADhammer's
default-build threat model but closing them before publish is the honest
move.

**Semver**: originally planned as 1.5.3 (patch); re-cut as 1.6.0 after
`cargo semver-checks` found 3 additive-but-strictly-breaking changes in
`adhammer-kerberos`'s public API — `TicketTimestamps.flags` (new pub field),
`ServiceTicket.session_etype` (new private field), and `CredResult::Malformed`
(new enum variant on a non-`#[non_exhaustive]` enum). Per the project's hard
rule *(additive/bugfix → patch, breaking → minor/major only)*, the correct
version for this release is 1.6.0, not 1.5.3. Strict reading of the Rust
reference would prefer 2.0.0; the near-zero external-consumer blast radius
(adhammer-kerberos first published at 1.5.2) justified the minor bump. No
command/JSON-shape/MSRV breakage otherwise. Ship gate + release scope:
`docs/PLAN_1.6.0.md` (supersedes the archived `docs/archive/PLAN_1.5.3.md`).

Also landed in 1.6.0 as semver hygiene:

- `#[non_exhaustive]` on `TicketTimestamps`, `ServiceTicket`, and `CredResult`
  so future 1.6.N additions to any of them don't re-trip the strict-semver
  lints that forced this minor bump. Downstream must construct via
  `::default()` + field assignment (TicketTimestamps) or accessor methods
  (ServiceTicket), and must carry a `_` catchall in `CredResult` matches.
- `attack asktgt`: UX wrap for existing-ccache collisions (seen in live-fire
  18). Matches on `io::ErrorKind::AlreadyExists` (not filesystem state, so
  permission-denied / disk-full don't trigger the misleading message) and
  surfaces "refusing to overwrite prior attack evidence — delete `<path>` and
  re-run, or pass `--out <different>`." Preserves the writer's safety intent
  (don't erase evidence of a prior attack step) with a one-click remedy.

### Hardening after 7-critic review

- `#[non_exhaustive]` blanket-applied to all public types in adhammer-kerberos
  (`KerbruteOutcome`, `Csr`, `Candidate`, `PkinitTgt`, `KeyCredential`, `Tgt`,
  `UnpacCreds` — the 7 not covered in the initial pass) so additive growth of
  any of these doesn't force another minor bump dance. Downstream matches on
  `KerbruteOutcome` must now carry a `_` catchall; downstream struct-literal
  construction of these types moves to the public getter / builder path.
- `ADHAMMER_EXPERIMENTAL` gate moved into `adhammer_kerberos::rbcd_impersonate`
  and `rbcd_impersonate_by_hash` themselves (the CLI-layer gate in
  `cli/src/attacks/rbcd.rs` is preserved as defense in depth, with the richer
  user-facing message) so a direct library consumer — SDK, future verb, test
  fixture — cannot accidentally bypass the experimental marker.

### Added

- **kerbcore swap (Phase 1, `crates/kerberos/src/unpac.rs`).** PAC_CREDENTIAL_INFO
  decrypt for AES128 / AES256 now routes through `kerbcore::KerberosKey` instead
  of `picky_krb::crypto::CipherSuite`. Same key-usage 16, same RustCrypto
  primitives underneath. RC4 path is unchanged (already picky-free). Migration is
  intentionally staged: `roasting`, `pkinit`, and `tgs` remain on picky-krb this
  release and land in follow-up 1.5.x patches.
- **S4U family — `s4u2self` / `s4u2proxy` / full RBCD chain as named entry
  points in `crates/kerberos/src/tgs.rs`.** Complete WS-UNPAC-TICKET follow-up
  work — the ticket-PAC extract path a plain PKINIT AS-REP cannot reach on
  modern KDCs is now available via S4U2Self → service ticket → PAC decrypt.
- **S4U-aware error hints in `cli/src/diag.rs`.** The classifier can now
  distinguish generic KDC error codes from the same codes emitted mid-S4U
  chain; the operator gets a chain-specific remedy instead of the generic
  KDC_ERR_C_PRINCIPAL_UNKNOWN advice that misfires here.
- **Premium report redesign.** New `crates/report/src/design.rs` +
  `crates/report/templates/` (`premium_passive_report.html` + `premium_report.css`
  + `premium_report.js`); `cli/templates/premium_guided_report.html` slimmed
  by ~440 lines as shared assets moved into the template dir. `graph_svg.rs`
  tweaked to match the new palette.
- **Guided / interactive polish.** `cli/src/guided.rs` +176 lines,
  `interactive.rs` +65 lines — smoother next-command hand-offs, cleaner
  session-restore behaviour.
- **`.github/dependabot.yml`** — kerbcore + template-asset paths added to the
  update matrix.
- **UX-beauty sweep (waves 1–4c + widgets).** Every heavy `attack`/`enum` verb and the
  interactive wizard reworked onto shared `cli/src/ui.rs` widgets (verb banner, summary
  box, stage checklist, table, `loot`/`step`). Output is calmer and consistent; the data
  on stdout is unchanged.
- **ldap/ldaps scheme-port-swap guard.** New pure `adhammer_collector::scheme_port_mismatch`
  warns BEFORE dialing when a URL swaps scheme and port (`ldaps://…:389` / `ldap://…:636`) —
  the most common first-use ldap/ldaps confusion. Explicit-port only, so default ports and
  IPv6 literals never false-warn.

### Changed

- **`crates/kerberos/Cargo.toml` description** updated to reflect the mixed
  picky-krb + kerbcore state during migration; the "(picky-krb)" parenthetical
  was misleading once unpac started using kerbcore.
- **`TicketTimestamps` / `ServiceTicket` public shape frozen to 1.5.2** during the
  kerbcore migration — `session_etype` is a private field + `session_etype()` getter,
  and the picky `KerberosTime` / `PrincipalName` public types are retained at the
  boundary via internal bridges — so 1.5.3 stays a patch (verified: 0 removed `pub`
  lines vs `v1.5.2`). `mssql.rs` gates `use anyhow::Context` behind its feature.

### Fixed

- **Interactive wizard false "LDAPS unreachable" (G-1).** The LDAPS-reachability probe
  sent a truncated TLS ClientHello that strict-Schannel DCs (Server 2019+/2025) reset,
  steering the operator into a plaintext fallback or a dead end. Replaced with a plain-TCP
  connect to 636 (matching `doctor`); the plaintext consent now threads through every
  action the session drives (G-2). Live-verified: the wizard LDAPS-binds + full-scans a 2025 DC.
- **Unified failure hints across CLI and wizard.** The interactive wizard and the guided/auto
  bind-failure path now use the shared `diag::fix_hint` table (account states, KDC/S4U codes,
  AD CS, PKINIT/KB5014754, SMB, the plaintext-bind guard) instead of a thinner connection-only
  diagnoser; a mid-handshake EOF/SASL class was folded into `fix_hint` so the direct CLI gains
  it too.
- **Contradictory double hint.** `main`'s top-level `fix_hint` no longer re-classifies an error
  chain that already carries an inner `→ cause:` hint, so the top line can no longer disagree
  with the stage cause (e.g. a scheme/port swap mislabeled as "LDAP signing").
- **ESC registry probe dropped mid-scan.** `scan` / auto's MS-RRP `\winreg` open silently
  skipped ESC6/7/10/11/16 on STATUS_PIPE_NOT_AVAILABLE (0xC00000AC) — a transient "no free pipe
  instance" race under the scan's own LDAP/SMB traffic, not a stopped service (the comment
  mislabeled it STATUS_ILLEGAL_FUNCTION). Now retried up to 4× with backoff, fresh SMB session
  each attempt; live-verified landing the ESC10 finding 3/3.
- **Audit fixes (C1 / F1 / F2 / F3 / Dc1).** Parse-fail defaults no longer bias toward
  "not vulnerable"; the HTML report escapes `"` and `'`; relay sanitizes `target_object` →
  filename; `#![forbid(unsafe_code)]` across every eligible library crate; README method
  counts + a CI drift guard corrected.
- **LDAPS cert-trust failures misread as "Other" (no hint).** A self-signed or
  unknown-CA DC certificate surfaces from rustls as `invalid peer certificate:
  UnknownIssuer` — wording neither `classify_bind` nor `fix_hint` matched, so
  `doctor` and the bind paths fell through to the generic "file an issue" line
  instead of the remedy. `fix_hint` now recognizes the rustls cert-verification
  wording and points the operator at `--insecure` (lab) or installing the issuing
  CA, and notes that binding by IP can trip hostname validation (use the FQDN).
  The AD CS "certificate template" wire string is guarded so it still routes to its
  own certutil remedy. Live-verified against a modern DC.

### Known

- **Public-clone bootstrap: `ms-pac-forge = { path = "../../../ms-pac-forge",
  version = "0.2" }` in `crates/kerberos`.** kerbcore 0.3.0 is now on crates.io and
  the workspace root uses plain `kerbcore = "0.3"` (the `path=` was dropped). The
  remaining sibling-path dependency is ms-pac-forge 0.2.0, not yet published
  (registry max = 0.1.3); anyone cloning without a sibling `../ms-pac-forge` at
  0.2.0 will fail to build until it lands. Resolved in this release's publish
  cascade, which pushes ms-pac-forge 0.2.0 to crates.io first (bottom-up) before
  the workspace crates.

### Verification

- 7-critic review run against release copy before publish; the RUSTSEC-2026-0346/
  0347/0348/0349 citations verified against the live advisory DB (all four real
  and attributable to rustls 0.23.46), and the kerbcore reach claim corrected to
  drop a DCSync credential-path mention — DRSUAPI replication decrypts with the
  DRS session key (RC4+MD5 / DES), so kerbcore's AES128/256 primitive has no
  role on that path. `attack unpac` wording tightened to the actual reach site
  (PAC_CREDENTIAL_INFO, key usage 16).

---

## [1.5.2] — GitHub 2026-09-19; registry publication in progress

Registry release preparation (2026-09-20): the maintainer authorized publishing
the twelve workspace crates from corrected main. The existing lightweight
`v1.5.2` tag and its binaries remain at `7b5e60b4200d2557760867a80d0f1f225e6915dc`.
Later validation-checker and receipt-test corrections are included in the
registry source; this is an explicit source-provenance difference, not a retag.
Registry availability and clean consumer verification must be checked separately.

### RH-CE opt-in + first-touch verbs + F4 · correctness/dep hardening · QoL flags · typed JSON · report polish

Additive integration cadence. No breaking changes to commands, JSON consumers,
the public Rust API, or MSRV. Ship gate: `docs/PLAN_1.5.2.md` (compressed scope,
2026-09-14).

### Added

- **Operator QoL flags.** Global `--fast` (and `ADHAMMER_FAST=1`) strips the
  deliberate pacing — the WMI command-output read-back backoff (~7.6s→~2.1s) and
  the conservative network-sweep timeouts — for a fast, authorized network;
  safety controls that protect the target (e.g. the spray lockout window) are
  NOT affected. `--quiet`/`-q` suppresses the decorative stderr chrome (spinner +
  progress narration) for scripting; stdout data and warnings/errors are
  untouched. `--no-color` folds into the `NO_COLOR` convention.
- **`--version` build provenance.** `--version` now prints
  `1.5.2 (<git-commit>, <date>)` via the new `adhammer_core::build` (build.rs);
  `-V` stays the short version. Off a git checkout every field falls back to
  `unknown`.
- **F-B4-full typed JSON.** `attack dcsync`, `attack secretsdump` and
  `enum samr` now emit structured `--json` (accounts + per-etype Kerberos keys;
  rid/name rows) — all six high-value data verbs are now typed. Text output is
  unchanged and the untyped envelope stays the fallback, so nothing regresses.
- **Report deliverable polish.** The HTML report gains an `@media print`
  stylesheet (ink palette, no mid-card page breaks, `<details>` forced open — the
  HTML now prints/PDFs clean), a `tool:` provenance line in the fingerprint
  footer (version + commit + date, kept OUT of the hashed JSON so determinism
  holds), and a top-level `schema_version` on the JSON (`REPORT_SCHEMA_VERSION`)
  so downstream consumers can pin the shape.
- **Fuzz: `lsa_offline` target** for the offline SAM/LSA decrypt chain
  (`adhammer_secrets::{local_dump, local_lsa}`) — closes the audit's
  "lsa_offline unverified" gap.

### Changed

- **KDBX body extract runs the Argon2d KDF once** (was run twice — in the verify
  step and again inside extract); the now-redundant `verify_password` wrapper is
  removed. The KDBX XML walk migrated to `quick-xml 0.41` (entity `GeneralRef`
  events + no `trim_text`, so passwords keep their spaces and `&amp;` round-trips).

### Fixed / Security

- **KDBX History bug (correctness).** `walk_kdbx_xml` treated every `<Entry>` as
  top-level, so any entry carrying a `<History>` version (the KeePass default)
  emitted the stale historical credential and dropped the live one — silently,
  since the inner ChaCha20 stream stayed aligned. An entry stack now binds fields
  to the innermost open entry and emits only live, top-level entries.
- **`rustls 0.23.43 → 0.23.45`** (RUSTSEC-2026-0285) — reachable via LDAPS and the
  ESC8 HTTP client.
- **`quick-xml 0.36 → 0.41`** — clears the default-binary DoS advisories
  (RUSTSEC-2026-0194 / -0195). The three RH-CE-feature-only transitive advisories
  (idna 0.4.0, quick-xml 0.37.5) are documented ignores in `deny.toml` +
  `.cargo/audit.toml` — absent from the default shipped binary.
- **Broken pipe.** `adhammer … | head` now exits quietly (SIGPIPE→`SIG_DFL` on
  Unix) instead of panicking with "Broken pipe"; a no-op on Windows.

### Added (prior 1.5.2 scope)

- **RustHound-CE opt-in adapter (feature-gated, live-fire-verified).** New
  `adhammer-bloodhound::rusthound_ce` module compiled ONLY under
  `--features rusthound-ce`. `run_over_shared_session(&mut ldap3::Ldap,
  &AdapterOptions)` re-uses the caller's already-bound LDAP session and runs
  RH-CE's `LdapOnly` collection; the existing `export_files` / `export_zip`
  path stays the default exporter. Session identity carries — no
  re-authentication. Additive `Collector::ldap_mut()` exposes the LDAP handle
  behind `#[doc(hidden)]` (borrow-only interop hook per plan; unstable).
  See `docs/PLAN_1.5.2.md` for the full contract, landmines, and
  distribution-mode decision matrix.
- **`scan --rusthound-ce <PATH>` CLI flag** (visible only under
  `--features rusthound-ce`). Co-runs RH-CE alongside the ADhammer scan;
  the emitted ZIP is a full BloodHound-CE v6 ingest bundle. RH-CE 2.5.13
  emits 13 JSON files (7 BH-CE core: `users`/`groups`/`computers`/`ous`/
  `domains`/`gpos`/`containers`, plus 6 ADCS extension:
  `aiacas`/`enterprisecas`/`rootcas`/`certtemplates`/`issuancepolicies`/
  `ntauthstores`). Every file carries `meta.version=6` and the sample
  user carries the full BH-CE ACE-graph schema (Aces, AllowedToDelegate,
  ContainedBy, DomainSID, HasSIDHistory, IsACLProtected, IsDeleted,
  ObjectIdentifier, PrimaryGroupSID, Properties, SPNTargets,
  UnconstrainedDelegation). Live-fire-verified structurally against
  corp.local (2022server, 2026-09-14) — meta.count matches data length
  for all 13 files. UI-level ingest not verified in this session (no
  Docker available); shape validation confirms BH-CE v6 compatibility.
- **H-E RH-CE polish**: the `--rusthound-ce` flag now (a) accepts either a
  directory OR a `.zip` file path (uses parent dir when the arg ends in
  `.zip`), (b) auto-creates the output directory if it does not exist,
  (c) surfaces the emitted ZIP's byte size in both the success line and the
  StageChecklist row. Live-verified 28,536-byte ZIP against corp.local.
- **`enum ldap-info` (H-F)** — no-cred anonymous RootDSE fingerprint.
  Single verb pulls 21 operational attributes over an anonymous LDAP bind
  and derives the realm short-name + DC computer account from
  `ldapServiceName`. Backed by new
  `adhammer_collector::read_rootdse_rich` / `RootDseRich` (additive; does
  not disturb `read_rootdse_anonymous`). Live-verified against corp.local
  2022server (`CORP.LOCAL`, forestFunctionality=7, 5 naming contexts,
  4 SASL mechs surfaced without credentials).
- **`check wdigest` (G-D)** — MS-RRP probe of
  `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential`.
  Reports a Critical finding (id `C-WDigestEnabled`, MITRE `T1003.001`)
  when the value is DWORD 1, and a graceful "absent (OS default, safe)"
  when it isn't present (the modern Windows default; matched via the
  `BaseRegQueryValue failed (win32 2)` wire response). Skips cleanly when
  the target's Remote Registry service is disabled (Server 2016+ default;
  wire response `0xC00000AC`) rather than erroring out. Live-verified
  against corp.local on both 2019 and 2022 DCs.
- **`enum anon-services` (G-E)** — bundled TCP probes for anonymous
  service exposure that AD-focused sweeps miss: rsync 873 daemon module
  list, FTP 21 `USER anonymous`, TFTP 69 (UDP probe deferred with pointer
  at `nmap -sU`). Each probe short-timeouts and reports one of
  `closed / filtered` / `reachable, anonymous refused` / `ANONYMOUS OK`.
  The SMB-null case stays with the existing `enum nullbind` /
  `enum host --anon` verbs.
- **`creds kdbx-extract` (F4b) — real KDBX4 decrypt + XML walk +
  protected-field unmask.** Given a KNOWN master password, runs the full
  KeePass pipeline: SHA-256 composite key → Argon2d KDF → SHA-512 HMAC
  base key → HMAC-SHA-256 header verify → HMAC-block reassembly of the
  body → outer cipher (AES256-CBC or ChaCha20 via Cipher UUID branch) →
  gzip inflate → inner header TLV parse → SHA-512-expanded inner ChaCha20
  key/nonce → `quick-xml` walk of Entry/String pairs → base64 + ChaCha20
  XOR of every `<Value Protected="True">` in document order. Prints
  `Title\tUserName\tPassword\tURL` per entry. Live-verified against two
  pykeepass-generated KDBX4 files (1 entry + 3 entry multi). New deps:
  `chacha20 0.9`, `flate2 1` (rust_backend, no zlib link), `quick-xml 0.36`.
- **`creds kdbx-crack` (F4a) — intentionally NOT in-tree.** hashcat mode
  13400 + `keepass2john` already own KeePass password brute; adhammer's
  role starts once the password is recovered externally. `docs/GAPS.md`
  and the `creds kdbx-extract --help` copy both point at the standard
  hashcat pipeline explicitly.
- **Workspace pin**: `rusthound-ce = "=2.5.13"` with
  `default-features = false, features = ["nogssapi"]` — the exact-version pin
  is required because 2.5.8 (what a `"2.5"` requirement resolves to) predates
  `CollectionMethod::LdapOnly` and the certificate-auth fields the adapter
  references. `nogssapi` avoids the Kerberos/GSSAPI system-lib requirement
  (`libclang` / `libkrb5-dev`).

### Fixed — 1.5.1 live-fire UX gaps (corp.local, 2026-09-14)

- **UX-A: `adhammer run` on Windows now auto-detects system DNS servers.**
  `system_nameservers()` (`crates/collector/src/discovery.rs`) shells out to
  `Get-DnsClientServerAddress -AddressFamily IPv4` under `#[cfg(windows)]`;
  no new dependency, loopback IPs skipped, any failure falls back to the
  original "pass `--dns-server`" bail. Unix `/etc/resolv.conf` path
  unchanged.
- **UX-B: `doctor` bind classifier now names generic InvalidCredentials AND
  bare `strongerAuthRequired`.** The 1.5.1 classifier only caught the
  Windows sub-status text (`data 52e`, `data 80090346`); Server 2019/2022
  and native-`S.DS.Protocols` paths often surface only the LDAP result code
  (`rc: 49,`) or the SASL name (`(strongerAuthRequired)`) — those now
  classify correctly. Doctor also honours the "-vv for raw diagnostic"
  promise: the raw wire error is now logged at `debug!` level so the flag
  actually produces the line the "Other" hint pointed at. Three regression
  tests seeded from the wire responses that produced the misclassification.
- **UX-C: `scan --domain <REALM>` accepted for CLI-muscle-memory parity
  with `doctor --domain`.** Hidden clap arg (`hide = true`) that logs an
  info line and lets `scan` continue to derive the realm from RootDSE.
  Prevents the "unexpected argument" refusal seen in the 2026-09-14
  live-fire.
- **UX-D: AS-REP roast now names the KRB-ERROR cause instead of dumping
  raw ASN.1 parse text.** `asrep_roast` (`crates/kerberos/src/lib.rs`)
  parses the response as `KrbError` when it isn't an `AsRep` and maps the
  RFC 4120 `error_code` to a named cause: `KDC_ERR_C_PRINCIPAL_UNKNOWN`
  (6), `KDC_ERR_ETYPE_NOSUPP` (14), `KDC_ERR_CLIENT_REVOKED` (18),
  `KDC_ERR_KEY_EXPIRED` (23), `KDC_ERR_PREAUTH_FAILED` (24),
  `KDC_ERR_PREAUTH_REQUIRED` (25). Corp.local `roastme` now reports
  `KDC_ERR_KEY_EXPIRED — reset it before roasting` instead of `Expected
  Application number tag 11 but got: 30`.

### Notes

- The 1.5.2 track absorbs the ENTIRE 1.6.0 backlog (v2, 2026-09-14). Tractable
  items in-scope: F1a–d (pass-the-cert / shadow-cred / U2U-NT), F2 (ADCS
  ESC4→ESC1), F3a/b (trust-mint + trust-dump), F4a/b (KDBX crack + extract),
  F5 (LSASS-parse), machine-add, silver + golden ticket forges, WDigest
  check, rsync/smb-anon/ftp-anon enum triplet, H-A `attack rbcd`, H-B
  `attack ntds-offline`, H-C `attack coerce-listen` (PetitPotam / DFSCoerce /
  PrinterBug), H-D `attack mssql` (TDS 7.4 from-scratch), H-E RH-CE polish,
  H-F `enum ldap-info`. Two STRETCH items retain named blockers and ship
  feature-gated only when their blocker clears: S1 kerbcore-for-picky-krb
  swap (frozen `picky-krb 0.9→0.12` — swap must be feature-gated, no version
  bump), S2 PSExec/WMIExec/AtExec/DCShadow-DRSR (WS-4-P2 sealed-RPC
  STATUS_PIPE_BUSY — verbs land with fault-classified `[hint]` fallbacks
  until Wireshark capture from domain-joined Windows completes).
- The 1.5.1 live-fire against corp.local (2019 + 2022 DCs, 2026-09-14)
  surfaced four UX gaps that land in 1.5.2: `run` Windows resolver
  auto-detect, `doctor` classifier's `52e`/`strong-auth` mapping,
  `scan --domain` flag-surface parity with `doctor`, and AS-REP roast raw
  ASN.1 noise. Each ships with a regression test seeded from the wire response
  that produced the misclassification.

## [1.5.1] — 2026-09-11

Operator-UX + reliability maintenance release. No breaking changes to commands,
JSON consumers, the public Rust API, or the Rust 1.88 MSRV.

### Fixed — P0 shipping blocker (CVE-adjacent auth silent-fail)

- **`SecretString::From<String>` / `From<&str>` now expand `@file:PATH` and
  `env:VAR` credential references** (`crates/core/src/redact.rs`). Clap-derive
  routes CLI args through `<T as From<String>>::from` (its default
  `TypedValueParser` picks it over `FromStr` when both exist). The pre-1.5.1
  impls were identity constructors — every authenticated verb since 1.5.0
  silently sent the LITERAL reference string (`@file:/tmp/pw.txt`,
  `env:ADHAMMER_PW`) to the DC as the password bytes. The DC rightfully
  returned `AcceptSecurityContext error, data 52e (InvalidCredentials)` and
  the classifier reported "bad credentials", leaving operators hunting a
  phantom auth error with known-good secrets.
  - Wire-diffed on 2026-09-11 against an external live DC: `adhammer scan` bind
    sent `simple: @file:/tmp/pw.txt`, ldapsearch bind sent
    `simple: <pw>` — identical creds, identical wire path,
    different bytes.
  - Fix: shared `expand_credential_reference()` helper. Both `From<String>`
    and `From<&str>` route through it. Malformed reference → stderr WARN +
    empty secret — never leaks the raw literal as bytes (that would ship
    `@file:/tmp/pw` as the password and mislead the operator into wondering
    why the DC rejected obviously-correct creds).
  - Guard: five regression tests in `crates/core/src/redact.rs` cover
    `From<String>` + `From<&str>` for `@file:` and `env:` (present + missing),
    plus the identity-path for plain values.
  - Blast radius: doctor / scan / enum / attack — every verb that takes a
    `--password @file:...` or `env:...` was silently sending the wrong bytes.

### Added — WinRM PowerShell shell type + doctor UX alias

- **`attack winrm --shell {cmd,powershell}`** flag (`cli/src/winrm.rs`,
  `cli/src/attacks/winrm_exec.rs`). Adds a `ShellType` enum + a
  `ShellKind` clap wrapper; wraps the command as `cmd.exe /c <cmd>`
  (default, pre-1.5.1 behavior) or
  `powershell.exe -NoProfile -NonInteractive -Command <cmd>`. Threads the
  chosen `ShellType` through `WinRm::connect` / `create_shell_soap` /
  `header` / `command_soap` so the ResourceURI matches. **Partial fix**:
  the WSMan PS-flavor Windows-Shell URI is NOT accepted on Server 2019+ —
  those hosts require the full PSRP runspace URI + PSRP framing (filed
  for 1.6). The flag is in place today so hosts that accept the plain PS
  shell URI can be driven from adhammer.
- **`doctor --realm` visible alias** for `--domain` (`cli/src/doctor.rs`).
  Doctor's `///` doc reads "AD / Kerberos realm" but the flag was
  `--domain` only. Kerberos-world muscle memory types `--realm` and hit
  `error: unexpected argument '--realm'`. Both names now work; behavior
  identical.

### Added — scaffolding-honesty markers

- `lsa lsass-parse` marked `**[SCAFFOLDING]**` + `#[command(hide = true)]`
  + runtime stderr banner. The verb parses the outer MDMP header + stream
  directory only — it does NOT walk lsasrv.dll symbols and does NOT
  extract WDigest / MSV1_0 / TSPKG / Kerberos / SSP secrets. Hidden from
  `--help` per the 1.4.7 `check krb-seal` precedent; invocable by name.
- `kerb trust-dump` marked `**[PARTIAL]**`. The LDAP-side half works
  (inventory of `trustedDomain` objects); the LSA-side secret extract
  (`G$$<partner>` via `LsarRetrievePrivateData`) is blocked on
  `ms-lsad v0.3` and prints an inline `[hint]` at the gap site.

### Added — CONTRIBUTING § "Referring to external tools"

- Documents the distinction between competitor-mentions (banned) and
  `gap_hint.rs`-shape operational-humility markers (allowed). Reviewer
  rubric for PRs adding new gap-hint entries.

### Added — Kerberos + AD CS chains + universal gap-hint pattern

- **`kerb pkinit`** (F1a) — raw pass-the-cert as a first-class verb: `--key
  <pem> [--cert <path>]` (DER or PEM) `--user --realm --kdc [--out
  <path>]` → PA-PK-AS-REQ → AS-REP → reusable ccache. Reuses the mature
  CMS/DH/AS-REQ path from `adhammer-kerberos::pkinit`. Rejects `.pfx`
  inputs with the `openssl pkcs12` one-liner hint. Chains cleanly from
  `attack shadowcred --add` (key-trust) or `attack esc1` (cert-based).
- **`kerb u2u-nt`** (F1c) — Kerberos-group alias for `attack unpac`:
  PKINIT then extract the NT hash from the AS-REP's
  `PAC_CREDENTIAL_INFO` padata at key usage 16. Same code path as the
  existing `attack unpac`, exposed under the Kerberos group so operators
  find it where they expect.
- **`attack esc4 --chain-esc1 --alt-name <UPN> --ca <NAME>`** (F2) — ESC4
  → ESC1 in one call: weaponizes the writable template, chains straight
  into `attack esc1` with the same auth (SMB creds derived from the LDAP
  bind identity, NetBIOS from the base DN, SMB host from the LDAP URL),
  and — with `--restore` — writes the template's original flags back on
  finish (win or fail), leaving no persistent ESC1 vuln on the DC.
  `--chain-esc1` implies `--commit` (the write must happen for esc1 to
  see the vulnerable state).
- **`creds gpp-decrypt`** (F6) — MS14-025 GPP `cpassword` → plaintext as a
  standalone verb (takes the base64 string on the CLI or via `--file`;
  optional `--account <name>` prefix for scripted pipelines). Wraps
  `adhammer_sysvol::gpp::decrypt_cpassword` — the same primitive that
  runs during SYSVOL scans, now callable on a `cpassword` pulled from a
  third-party dump or an SMB share triage.
- **`adhammer gaps`** — list every documented adhammer gap with the
  external tool to swap in (`impacket-*`, `certipy`, `pypykatz`,
  `rusthound-ce`, `keepass2john`) and a `docs/GAPS.md#anchor` for the
  full story. Backed by a shared runtime `[hint]` block emitted at gap
  sites on stderr (3-line contract, `--json` stdout stays pure). See
  `docs/GAPS.md`.
- **`attack esc4 --enrollee <principal>`** and **`kerb pkinit --key <file.pfx>`**
  now surface the corresponding external-tool hint instead of an opaque
  error / warning.
- **Interactive front-door: Pass-the-Cert wizard.** The cold-start goal
  picker now offers a third option alongside Recon-no-creds and
  Authenticated: PTC walks the operator from a PEM key OR a PFX bundle to
  a TGT ccache, then optionally chains PKINIT → NT-hash extract for PtH.
- **`kerb pkinit --pfx <bundle> [--pfx-password]`** (F1a v2) — inline
  PKCS#12 decode via the pure-Rust `p12` crate; extracts the private key
  (PKCS#8 PEM re-serialized) + first client cert (DER) and hands both to
  the existing PKINIT primitive. `--key`/`--cert` still work.
- **`ldap auth`** (F1b) — LDAPS bind via a TLS client certificate (SASL
  EXTERNAL). Hand-rolled rustls + minimal LDAP encoder because the
  workspace's ldap3 does not expose a client-cert TLS setter. Accepts
  `--pfx` or `--key`+`--cert`; on success prints the DC's `BindResponse`
  resultCode + matchedDN + diagnosticMessage. Bind test only — persisting
  the session in the collector is a follow-up workstream.
- **`kerb trust-mint`** (F3) — mint a cross-realm TGT from a trust key.
  Thin wrapper over `attack asktgt --nt-hash` targeting the foreign KDC
  with a `$`-suffix trust account (`kerb trust-mint --user PARENT$
  --realm PARENT.LOCAL --kdc parent-dc --nt-hash <rc4>`).
- **`kerb trust-dump`** (F3, LDAP side) — enumerate `trustedDomain`
  objects (partner FQDN, direction, type, trust-attributes bit summary)
  under `CN=System`. Emits the `[hint]` external-tool block for the
  LSA-side secret extract (`G$$<partner>` via `LsarRetrievePrivateData`),
  which lands when `ms-lsad v0.3` publishes.
- **`lsa lsass-parse <dump.dmp>`** (F5, scaffold) — parses a Windows
  minidump's outer header + stream directory, prints a triage summary
  (arch / OS build / stream inventory / "full LSASS walk viable?"), and
  emits the specialist-tool `[hint]` block for the credential extract.
  Per-Windows-build symbol walk is follow-up work; the CLI surface is in
  place so scripts can preserve muscle memory.
- **`Single attack` menu** now surfaces `Kerb PKINIT`, `Kerb U2U-NT`, and
  `GPP decrypt` under the "Creds" category — the wizard collects only the
  minimum-required inputs (session defaults for realm/kdc/user).
- **Typed JSON** for the highest-value data verbs. `attack roast`,
  `attack laps`, and `attack gmsa` now emit `{command, success, typed:
  {kind, ...rows}, evidence: <text>}` from `--json`, structured for SIEM
  ingest. Deeper verbs (dcsync/samr/secretsdump) keep the text-envelope
  fallback and follow in a later commit.

### Added — first-touch operator UX

- `adhammer doctor` — pure-diagnostic preflight: DNS SRV DC discovery, a TCP
  port matrix (88/389/445/636/3268), and an optional credentialed bind whose
  failure is classified into a named fix. Honest as an automation gate — each
  probe is `ok`/`warn`/`fail`/`skipped`, the process exits non-zero on a failed
  or inconclusive run, `--timeout` bounds every probe and the bind, `--socks`
  reachability goes through the real pivot, and `--json` emits the machine result.
- Copy-pasteable **next command** per finding in the HTML + Markdown reports —
  flags match the real argument structs, with shell-safe substitution and exact
  ESC-class matching (no `esc1`↔`esc11` collisions). JSON stays clean.
- `adhammer completions <shell>` (bash/zsh/fish/powershell) and `adhammer man`.
- `--examples` and root `--help` quickstart recipes.
- A shared error→fix classifier: recognized failure classes surface a named fix
  as the headline instead of an opaque error dump.
- No-credential recon path in the interactive front door — a cold start opens a
  goal picker (Recon, no creds / Authenticated); Recon routes to the black-box
  `run` flow.
- `--allow-plaintext-ldap` (lab DCs without an LDAPS certificate) and
  `--gpp-dump-out` (write recovered GPP material to a file).

### Fixed

- `run --deep`/`--web` now include the anonymous SMB posture and web-fingerprint
  results in `--json` output — previously they were computed then dropped, so a
  JSON consumer only saw the DNS discoveries.
- HTML reports: a scan with **zero findings and zero executed checks** (auth
  failed, DC unreachable, early bail) no longer renders the green "no
  vulnerabilities identified" assurance banner — it now shows an explicit
  "Inconclusive — no checks recorded" notice, so a blocked scan can't read as a
  hardened DC.
- Progress/section narration goes to stderr under `--json`, keeping stdout pure.

### Security

- Leak-prevention hook hardened (NTLM-hash and `WIN-` hostname shape patterns; a
  local untracked secrets file); scrubbed a lab DC hostname from an in-tree
  comment.

### Changed

- Removed internal-only planning/governance document references from the public
  code, docs, and manifests; readers are pointed at `VECTORS.md`,
  `docs/VALIDATION.md`, and `SECURITY.md`.

## [1.5.0] — 2026-09-04

Capability push: no-credential black-box AD assessment surface. Turns
adhammer from an authenticated audit tool into a first-touch engagement
tool that can characterise a domain from zero credentials — DNS
discovery → per-DC HTTP fingerprint (ADCS ESC8 relay surface, RD Web,
ADFS, OWA/EWS, SCCM) → per-DC anonymous-SMB posture (SAMR / srvsvc
sessions+shares / wkssvc / lsarpc) → per-DC anonymous SYSVOL walk for
GPP `cpassword` (MS14-025) — and adds a coercion-vector matrix + a
hashcat-mode annotator on every roast-emitted hash. See `VECTORS.md` for the
capability inventory and `docs/VALIDATION.md` for the evidence-backed support
matrix.

### Added — no-credential enumeration verbs

- **`adhammer run`** — hand-rolled RFC 1035 DNS resolver + scope-driven
  SRV discovery (`_ldap._tcp.dc._msdcs`, `_kerberos._tcp`, `_gc._tcp`)
  filtered to `EngagementScope` includes / excludes. No hickory / no
  external DNS crate. `WS-FOUNDATION-DNS-HANDROLL`,
  `WS-FOUNDATION-BLACKBOX-CLI`.
- **`adhammer run --web`** — chains an HTTP(S) fingerprint on every
  discovered DC IP: 13 endpoints incl. `/certsrv/` (ESC8 relay tell),
  RD Web, ADFS sign-in + FederationMetadata, OWA/EWS, Autodiscover,
  SCCM. `WS-WEB-FP`, `WS-BLACKBOX-COMPOSE`.
- **`adhammer run --deep`** — per-DC anonymous SMB posture in one null
  session per host, using the shared `probe_host` composition core.
  `WS-BB-HOST`.
- **`adhammer enum web`** — standalone version of the fingerprint.
- **`adhammer enum nullbind`** — anonymous SAMR user enumeration
  (enum4linux-style RID cycling over a `login_null` SMB session).
  `WS-FOUNDATION-NULLBIND`.
- **`adhammer enum rpc-null`** — anonymous RPC surface probe: srvsvc
  `NetSessionEnum` + wkssvc `NetrWkstaUserEnum` + lsarpc
  `LsarOpenPolicy` over one null session; reports which interfaces the
  DC exposes anonymously. `WS-BB-RPCNULL`.
- **`adhammer enum shares --anon`** — anonymous share enumeration via
  srvsvc `NetrShareEnum` level 1 (`SHARE_INFO_1`). `WS-BB-SHARES`.
- **`adhammer enum host --anon`** — single-shot enum4linux-ng-shape
  posture: SAMR users + srvsvc sessions/shares + wkssvc + lsarpc over
  ONE null session. `WS-BB-HOST`.
- **`adhammer enum sysvol`** — SYSVOL walk over SMB2 `QUERY_DIRECTORY`
  for Group Policy Preferences XML files; decrypts recovered
  `cpassword` blobs with the public MS14-025 AES key. Supports `--anon`
  (null session) and `--user` (authenticated). Recovered plaintext
  never touches stdout — write with `--dump <path>` to a
  0600 / protected-DACL secret artifact via `write_secret_artifact`.
  `WS-SYSVOL-ANON`.

### Added — active-attack surface

- **`adhammer attack coerce --scan-all`** — runs every coercion vector
  (PrinterBug / PetitPotam ×2 pipes / DFSCoerce / ShadowyCoerce) over
  one authenticated login and prints a which-fired matrix. Handles
  RPC timeout, BIND context reject, `STATUS_OBJECT_NAME_NOT_FOUND` on
  absent pipes, and BIND_NAK without panicking. `WS-COERCER`.
- **`adhammer attack roast` — hashcat-mode annotation.** Every
  Kerberoast + AS-REP hash written to stdout carries an
  `[hashglass] -m <mode> "<name>" conf=<c>` companion line on stderr;
  stdout stays hashcat-pipe-clean. `WS-HASHGLASS`.

### Changed — sibling protocol crates

- **smb2-client 0.2.1 → 0.2.3.** New `login_null` (anonymous IPC$
  session), new `list_directory` (SMB2 `QUERY_DIRECTORY`,
  `FileDirectoryInformation` class 1) with bounds-checked +
  loop-bounded parser (`NextEntryOffset` must strictly advance; a name
  overrunning its record ends parsing without OOB read; response fixed
  part guarded before direct-indexing helpers), and non-deleting
  `read_file` (distinct from the existing delete-on-close
  `read_file_delete`). Empty-name CREATE (share-root open) fix:
  `NameOffset` still points at a real byte + mandatory 1-byte buffer,
  otherwise Windows returns `STATUS_INVALID_PARAMETER`. Consumed by
  `enum sysvol` and every anon-SMB verb.
- **dcerpc 0.2.8 → 0.2.9.** New `srvsvc::NetrShareEnum` (opnum 15,
  `SHARE_INFO_1`) with the same allocation-bound discipline as the
  existing `NetSessionEnum`: attacker-controlled `EntriesRead` bounded
  against the remaining stub before `Vec::with_capacity`; hostile
  server sending `EntriesRead=0xFFFFFFFF` + truncated tail returns
  `Err(Protocol)`, not an OOM abort. Consumed by `enum shares --anon`
  and `enum host --anon`.

### Added — dependencies

- **hashglass** (workspace dep, path-only until published) —
  pentester-focused hash-type identifier; consumed by `attack roast`
  to annotate emitted hashes with their hashcat mode + confidence.
  Version pinned as `{ path = "…", version = "0.1" }` so
  `cargo deny check bans` treats it as a non-wildcard dep.
- **ipnet 2.11** (workspace dep) — CIDR + IP-address types for
  `EngagementScope` includes / excludes.

### Local-only (blocks full crates.io publish — GitHub-only release)

- Root `Cargo.toml` declares `[patch.crates-io]` overrides pointing
  `smb2-client` and `dcerpc` at their sibling worktrees. Both must be
  stripped and clean registry resolution proven before a full
  ecosystem publish, per governance §4.2 and Ecosystem-Readiness
  §C.4. `hashglass 0.1.0` is not yet on crates.io — publishing
  adhammer requires `WS-HASHGLASS-PUBLISH` to close first.

### Governance + policy formalisation

- Formalised local maintainer release controls and kept them outside the
  public documentation surface. Public release truth remains in the
  validation ledger, changelog, security policy, and release evidence.
- **WS-MSRV-POLICY** — `docs/POLICY_MSRV.md` as single source of truth
  for how MSRV moves, with a `<!-- MSRV-BASELINE:X.Y -->` anchor tied
  to `[workspace.package].rust-version` in Cargo.toml.
  `scripts/check_msrv_baseline.py` fails CI on drift, forcing any
  future MSRV bump to touch the policy doc in the same reviewed diff.
  Baseline unchanged at 1.88.
- **WS-RECEIPT-SCHEMA** — `docs/receipts/schema.json` (JSON Schema
  draft-07) formalises the receipt shape `check_validation_ledger`
  already relies on; `scripts/validate_receipt.py` (hand-rolled
  schema-subset validator, no `jsonschema` dep) cross-checks version +
  windows_label vs the `<version>__<label>.json` filename so the two
  can never disagree silently. JSON companions added for
  `1.5.0__release-evidence.json` and `1.5.0__kali_pty.json`.
- **WS-CASCADE-REHEARSAL** — `scripts/cascade_rehearsal.sh` runs
  `cargo publish --dry-run --allow-dirty --no-verify` for every
  publishable crate in DAG order and reports pass/fail per crate.
  Exit-code contract distinguishes green (0), expected fail-closed
  (2 — `[patch.crates-io]` present so a real cascade can't proceed
  yet), and unknown failure (1). Wired into CI as an informational
  `continue-on-error` job.

### Deferred out of 1.5.0

- **WS-ADVISORY-CLEANUP** (`RUSTSEC-2023-0071`, rsa 0.9 Marvin
  sidechannel) — scope is deeper than the plan estimated. The `rsa`
  crate is actively used across `crates/kerberos/src/csr.rs` (CSR
  generation), `crates/kerberos/src/pkinit.rs` (PKINIT sign/decode),
  and `cli/src/attacks/icpr_esc1.rs` (RSA key generation), AND reaches
  the tree transitively via the external `ms-icpr 0.1.2` sibling.
  Full removal is a crypto-migration workstream that needs its own reviewed
  version contract — a 1.5.1 candidate. The advisory ignore in `.cargo/audit.toml` and
  `deny.toml` remains with its dated rationale.
- **WS-DEPS-MAJORS** (picky-krb 0.9 → 0.12) — prior 2026-09-01 attempt
  was reverted; ~30+ mechanical edits owed with an underlying failure
  mode to understand first. Own workstream. 1.5.1 candidate.
- **WS-FUZZ-DEEP** — definition of done is 7 consecutive nights green.
  Cannot compress into a session; runs continuously post-tag.
- **WS-LDAPS-CB-INVESTIGATE** — needs live packet capture against
  2019 / 2022 / 2025 DCs; lab unreachable at receipt-write; will spawn
  a follow-up implementation ticket only if it finds evidence.
- **WS-CLI-SHRINK** — 5 deferred callsite items; ~500 LOC refactor;
  own reviewed batch, not tacked onto the release.

## [1.4.10] — 2026-09-02

Hardening patch on top of 1.4.9 — bug-fix / defence-in-depth only, no
new operator-observable capability. The 1.5.0 branch carries the black-box
no-credential assessment capability push on top of this tree.

### Post-release polish on `main` — 2026-09-03

- Migrated all six production ccache sinks and all six production private-key
  sinks to `write_secret_artifact`; certificates, CSRs, reports, and replay
  stubs remain ordinary non-secret outputs.
- Repaired the helper's no-clobber contract: an existing path is preserved and
  returns `AlreadyExists` instead of being deleted before `create_new`.
- Windows secret creation now supplies a protected owner/SYSTEM/Administrators
  DACL directly to `CreateFileW(CREATE_NEW)`, including long-path handling and
  regression tests for the ACL and paths beyond 260 characters.
- Secret keys are persisted before irreversible Shadow Credential writes and
  certificate-enrollment requests, preventing an existing output path from
  leaving an unusable remote credential or mismatched on-disk cert/key pair.
- CI now distinguishes registry-independent package inventory from the manual
  post-cascade crates.io resolution check, so a GitHub-only tag is not marked
  red merely because same-version crates are intentionally unpublished.
- The release matrix now includes `x86_64-apple-darwin` on GitHub's Intel macOS
  runner. Distribution is fully aligned at 1.4.10: GitHub source + tag +
  release binaries, plus all 12 crates published to crates.io in the
  bottom-up cascade (core → secrets/ldap/graph/sysvol/kerberos/collector/
  bloodhound → checks → report → sdk → adhammer).

### Security

- **BF-1 — refuse authed plaintext LDAP-389 simple_bind.** New
  `crates/collector/src/lib.rs::require_bind_integrity` refuses to send
  an authenticated `simple_bind` over plaintext `ldap://` unless the
  operator sets the new `LdapConfig.allow_plaintext_bind = true`
  explicitly. Anonymous binds stay allowed (no credential in flight);
  GSSAPI over 389 stays allowed (SASL sealing on the wire); LDAPS stays
  allowed. Called from `Collector::connect` before the socket dials.
  1.4.9 AH-003 fixed the *write* path only; this closes the *read*
  path. 5 regression tests cover every branch.
- **BF-2 — GPP plaintext boundary.** `crates/sysvol/src/gpp.rs::
  decrypt_cpassword` now returns `SecretString` (was bare `String`).
  `GppHit.password` is `SecretString`. `finding()` no longer embeds
  plaintext into `affected[]` or `evidence.value` — the report body is
  redacted. New `write_dump()` helper is the ONE authorized exposure
  site (`.expose_secret()` greppable — exactly one hit). Regression
  tests cover the boundary + the write-dump helper.
- **BF-7 — LDAP + SYSVOL resource budgets.** LDAP paged-search loop
  enforces `LDAP_MAX_ENTRIES_PER_SEARCH = 500_000`. SYSVOL walk
  enforces `SYSVOL_MAX_WALK_DEPTH = 32`, `SYSVOL_MAX_FILE_BYTES = 4
  MiB`, `SYSVOL_MAX_HITS = 10_000`. Refusals log at `warn`; never
  silent short-return.
- **BF-8 — output control-char sanitization.** New
  `adhammer_core::sanitize::sanitize_terminal_output` strips C0 (except
  `\n\t`), DEL, Unicode C1, CSI, OSC (BEL- or ST-terminated, byte-
  capped) and 2-byte ESC escapes. Wired at `Report::build` — every
  `Finding` (title/detail/impact/remediation/affected/evidence) and
  every `AttackPath` (principal/target/step endpoints/step commands)
  passes through before the JSON / HTML / Markdown / text renderers
  read them. `WireExchange` intentionally not sanitized (wire dumps
  must stay byte-exact for reproducibility). 15 unit tests + one
  cross-renderer regression test.

### Added

- **Foundation types** (patch-safe additive; observable capability
  lands in 1.5.0). `crates/core/src/scope.rs` — `EngagementScope`,
  `ScopeTarget`, `CheckId`, `CheckClass`, `FindingStatus`,
  `Capability`, `CapabilityKind`, `NextAction`, `SecretHandle`,
  `ScopeError`. `crates/sdk/src/blackbox.rs` — `BlackBoxRunner`,
  `RunPolicy`, `ConsentPolicy`, `CheckSelection`, `RunSummary`,
  `RunnerRefusal`.
- **BF-3 — cross-cutting excludes.** `EngagementScope::allows(ip,
  hostname)` treats excludes as cross-cutting across identity forms:
  an exclude on either the hostname or the IP blocks the target when
  the caller supplies both.
- **BF-4 — runner budgets.** `BlackBoxRunner::start_host(ip)` enforces
  `max_hosts` (first-touch counted, repeat touches free);
  `may_run` enforces `max_duration_secs`. `RunnerRefusal` is a distinct
  enum so reports can render "why not."
- **BF-5 — PostCred capability gate.** `may_run(check, PostCred)`
  returns `RunnerRefusal::PostCredRequiresCapability` unless at least
  one capability has landed via `record_capability`.
- **`adhammer_core::secret_write::write_secret_artifact`** — no-clobber
  create-file helper for secret artifacts. Unix: `OpenOptions::
  create_new + mode(0o600)`. Windows: `CreateFileW(CREATE_NEW)` with
  a protected owner/SYSTEM/Administrators DACL. `SecretArtifact` enum
  names the artifact class for error messages.
- **`compile_error!` boundary guard at `crates/collector/src/lib.rs`**
  for the `tls-native ⊕ tls-rustls` mutex. `--all-features` was never
  supportable on this workspace (ldap3 upstream guards the same
  mutex); the ship-gate references the existing "check supported
  feature variants" job instead.
- **Live-DC integration tests** landed under `cli/tests/live_safe.rs`,
  `cli/tests/live_impact.rs`, `cli/tests/common/`. All `#[ignore]`d
  and env-var-gated (`ADH_DC`, `ADH_IMPACT=1`). `cargo test` stays
  hermetic offline.
- **Fuzz targets** for the new defence surfaces:
  `fuzz_targets/sanitize_terminal.rs` (byte-level sanitizer) +
  `fuzz_targets/scope_hostname.rs` (scope JSON deserialize +
  hostname normalize).

### Fixed

- `cargo fmt --all --check` — closes CI-FAIL-2 by landing
  `cli/tests/live_safe.rs` under formatted state.
- **`scripts/scrub_receipt.py` — UTF-8 stdout + context-aware DES-key
  scrub.** WS-RECEIPT-UTF8 forces `sys.stdout/stderr.reconfigure(utf-8)`
  so non-ASCII glyphs (✗ ✓ box-drawing) in adhammer output no longer
  crash the scrubber on Windows (default cp1252). WS-RECEIPT-DES adds
  a context-aware pattern for `krbtgt:<alg>:<hex>` short-hex values
  that the length-≥32 rule missed (des-cbc-md5 keys are 16 hex chars).

### Live-DC receipts

- `docs/receipts/1.4.10__{2019,2022,2025}.md` — cross-version live-
  validation against `<lab-domain>` DCs (Windows Server 2019, 2022,
  2025). Every receipt scrubber-approved (0 leak-terms matches).
  Behavioral fingerprint confirms OS mapping: Server 2025's krbtgt no
  longer emits DES keys (deprecated in default config), 2019/2022 do.
  Passing verb set consistent across all 3 (enum_krb_users,
  attack_dcsync_krbtgt, attack_secretsdump) — LDAPS-bind verbs
  (scan / enum adcs / attack roast) fail uniformly, matching the
  documented WS-LDAPS-CB-INVESTIGATE hypothesis (channel-binding
  hardening across the 2019+ line).

### Deferred to 1.5.1

- WS-CLI-GPP-DUMP-FLAG: expose `--gpp-dump-out <path>` in
  `attack scan` to reach `write_dump`.
- WS-LDAP-INTEGRITY-RESPONSE-BYTES: byte-level cap on paged responses.
- WS-LDAP-INTEGRITY-FAKE-SERVER: hermetic fake LDAP server test.
- WS-CLI-PLAINTEXT-LDAP-FLAG: expose `allow_plaintext_bind` per verb.

### Bug carry from 1.4.9

- **BUG-19** — `pac_credential_info` fuzz-found panic (picky-krb
  0.9.6 `generic-array` in AES-CTS-HMAC-SHA1 decrypt). Production-
  mitigated via `catch_unwind` around `decrypt_ticket_pac`; fuzz
  build (`-C panic=abort`) cannot catch the panic, so fuzz stays red
  until picky-krb 0.12+ lands (1.5.0 `WS-DEPS-MAJORS`).
- **CI-1 closed on `main`** — every CI run performs registry-independent
  `cargo package --list` inventory for all 12 crates. Full registry resolution
  is an explicit manual post-cascade check because unpublished same-version
  workspace dependencies cannot resolve from crates.io before that cascade.

## [1.4.9] — 2026-09-01

### Security — SEC-1 protocol-library remediation (2026-09-01)

Closes every High and Medium finding from the 1.4.9 protocol/library
security review (`docs/AH-review 2026-09-01`, canonical revision
`9752c8f`). Every fix carries a same-cycle regression path.

- **AH-001 / AH-002 — LDAP BER hardening.** `crates/ldap/src/lib.rs`
  now rejects indefinite lengths, non-canonical long-form lengths and
  length octets beyond `MAX_BER_LENGTH_OCTETS = 4`; every arithmetic
  step uses `checked_add` / `checked_mul`; `read_tlv_in(buf, pos,
  parent_end)` bounds child TLVs to the enclosing container; a
  16 MiB `MAX_LDAP_MESSAGE_BYTES` cap and 15 s connect / 30 s I/O
  deadlines wrap every request. A hostile or misdirected LDAP peer can
  no longer drive unbounded allocation or an indefinite blocking read.
- **AH-003 — plaintext LDAP-389 write refusal.** `bind_ntlm` on the
  minimal `LdapClient` now errors out instead of accepting a password;
  post-bind SASL integrity is not implemented, so `--ldap389` write
  paths (`attack abuse --action add-keycred` in direct-auth mode) are
  refused pending verified LDAPS or a negotiated SASL layer. The
  relay bind (`sasl_step1` / `sasl_step2`) is deliberately preserved.
- **AH-004 / AH-005 — WinRM byte budgets and checked chunk framing.**
  `cli/src/winrm.rs` adds `MAX_WINRM_HEADER_BYTES = 64 KiB`,
  `MAX_WINRM_BODY_BYTES = 16 MiB`, `MAX_WINRM_CHUNK_LINE_BYTES = 1 KiB`,
  `MAX_WINRM_CHUNKS = 8192`, `MAX_WINRM_OUTPUT_BYTES = 64 MiB` and a
  60 s `WINRM_HTTP_READ_TIMEOUT` around every header + body read.
  Signature and chunk-size arithmetic use `checked_add`; ambiguous
  framing (chunked + `Content-Length`) is refused.
- **AH-006 — zeroizing `SecretString` end-to-end.** `crates/core/src/
  redact.rs` adds `SecretString` and `SecretBytes` newtypes with
  `ZeroizeOnDrop` plus redacted `Debug` / `Display`. `SmbAuth`,
  `LdapAuth`, `OptAuth`, `winrm::Secret::Password`, `shadowcred::
  pfx_password`, `guided::GuidedArgs.password` and the three
  `dialoguer::Password` prompt sites in `interactive.rs` now carry
  `SecretString`. `SecretString::FromStr` accepts `env:VAR`,
  `@file:PATH` or literal (deprecated) at ingress. `guided.rs`
  emits the argv `--password` value as the literal string
  `env:ADHAMMER_GUIDED_PASSWORD` and sets the env var on the child
  `Command` before `spawn` — the password literal never appears in
  child argv, so `ps` / `procmon` / `Win32_Process` cannot recover it.
- **AH-007 — write-DACL boundary validation.** `cli/src/attacks/
  abuse.rs` gains `validate_acl_bytes(&[u8])` which rejects
  `AclSize < 8`, requires the declared size to match the slice
  length, enforces `AceSize >= 4`, and walks every ACE with
  `checked_add`. `prepend_generic_all_ace` refuses malformed DACLs
  instead of panicking on out-of-range slice indices.
- **WS-001 / WS-002 — `windows-sddl` ACL bounds and NULL DACL state.**
  Sibling `windows-sddl 0.1.3` (commit `bb57722`) validates `AclSize`,
  requires `AceSize >= 8`, sanity-checks `AceCount`, models an
  explicit `DaclKind::{NotPresent, Null, Present}` and refuses
  descriptors whose DACL offset disagrees with `SE_DACL_PRESENT`.
  Cargo `[patch.crates-io]` points every workspace + transitive user
  at the local checkout until the release publishes.

### Live-validation receipts — 3 of 3 Windows versions

Full release matrix landed. Every receipt approved.

- `docs/receipts/1.4.9__2025.md` — <dc>, Server 2025.
- `docs/receipts/1.4.9__2022.md` — Server 2022.
- `docs/receipts/1.4.9__2019.md` — Server 2019.

**Consistent result across all three DCs:** the SMB / Kerberos verbs
pass (`enum_krb_users`, `attack_dcsync_krbtgt`, `attack_secretsdump`),
LDAP-dependent verbs (`scan`, `enum_adcs`, `attack_roast`) return the
same `AcceptSecurityContext error, data 52e` — Microsoft's default
LDAPS channel-binding hardening now rejects the NTLM SASL bind path
across the whole Server 2019 / 2022 / 2025 matrix, regardless of the
bind-identity form (`DOMAIN\user`, `user@REALM`, DN, sAMAccountName).
The SMB / Kerberos code path uses the exact same credentials
successfully, so this is a DC-hardening surface, not a credential
issue. The 1.5.0 workstream `WS-LDAPS-CB` addresses it end-to-end by
implementing LDAPS channel-binding tokens; until then, the SMB path
is the supported route for authenticated AD queries on any patched
Server.

Behaviour on the failing verbs is graceful-fail with a specific error
message + non-zero exit — the exact class of hardening the SEC-1
batch guarantees. No panics, no unbounded reads, no leaked secrets in
the failure paths (verified by the scrubber + pre-commit leak-hook on
every receipt).

### Fixed

- Install the AWS-LC Rustls provider at CLI startup so LDAP and AD CS TLS builders cannot panic
  when the MSSQL client also activates Rustls's `ring` feature.
- Remove the unused, unmaintained `rustls-pemfile` dependency and its advisory exceptions.
- Remove `ms-tds` and unvalidated `ms-gkdi` from the default dependency graph. MSSQL is now an
  explicit `mssql` feature; the collector adapter is available only through its owner crate's
  `experimental-gkdi` feature.
- Propagate the workspace MSRV to every published `adhammer-*` package and CI-check the supported
  default, native-TLS, and optional-capability feature combinations.
- Make `--no-default-features` a valid plain-LDAP build; LDAPS attempts fail before dialing with a
  clear instruction to select one of the mutually exclusive TLS backends.
- Resolve `env:VAR` credential references in the shared CLI boundary and fail closed when the
  reference is malformed or missing.
- Harden live-validation receipts: reject literal passwords and unsafe Windows labels, share one
  canonical leak-pattern list with the pre-commit hook, sanitize target-controlled output without
  putting the secret on a subprocess command line, and publish receipts only after JSON validation.

## [1.4.8] — 2026-08-30

**Capability-expansion release** — closes the "broad passive assessor → operational
offensive tool" gap. Original 20-vector plan lands **18 of 19 vectors LIVE**
(WS-SKELETON-KEY permanently dropped from plan; WS-DPAPI-MASTER-KEY moved deferred
→ LIVE after upstream dpapi-offline 0.1.1 landed the MS-DPAPI PBKDF2 fix), 1 deferred
to 1.4.9 with the rationale recorded below.
One sibling crate published as the WS-DPAPI-MASTER-KEY enabler (`dpapi-offline
0.1.1`, byte-oracle-validated on Server 2025); ADhammer itself and every other
sibling crate stay local this cycle.

### Added — Phase A: net-new implementations

- **WS-KERBRUTE** (`enum krb-users`) — Kerberos user enumeration via
  pre-auth-less AS-REQ. No LDAP creds needed; leaks user existence via KDC
  error codes (RFC 4120 §7.5.9: `PRINCIPAL_UNKNOWN` vs `PREAUTH_REQUIRED`).
  Also surfaces AS-REP-roastable accounts (`DONT_REQ_PREAUTH` flag) with a
  copy-pasteable `attack roast` command.
- **WS-DIAMOND-TICKET** (`attack diamond`) — variant of Golden that inherits
  real KDC-issued timestamps + cname from a legitimate TGT; only PAC
  groups/SIDs are attacker-chosen. Removes the anomalous 10-year-validity
  IOC that fingerprints Golden.
- **WS-SID-HISTORY-INJECT** (`attack golden --sid-history <SID>`) — canonical
  cross-forest SIDHistory injection; `golden.rs` docstring rewritten to name
  the vector with a paste-ready example.
- **WS-ESC1-EXPLOIT** (`attack esc1`) — 6-stage `StageChecklist`-wrapped ESC1
  exploit with explicit KB5014754 handling.
- **WS-ESC3-CHAIN** (`attack icpr-esc1` variants) — per-variant checklist
  builder + doc-name for the ESC3 Enrollment Agent chain.
- **WS-UNPAC-PKINIT** (`attack unpac`) — PKINIT with a cert, extract NT hash of
  the impersonated principal from the AS-REP's `PAC_CREDENTIAL_INFO` padata
  (MS-PAC §2.6); chains into pass-the-hash. New module
  `crates/kerberos/src/unpac.rs` (~320 LOC) with two unit tests + KEY_USAGE
  constant KERB_NON_KERB_SALT (16).
- **WS-DPAPI-MASTER-KEY** (`attack dpapi-master-key`) — offline classic-DPAPI
  masterkey decryption. Given a masterkey file from `%APPDATA%\Microsoft\
  Protect\<SID>\<GUID>` and either a password or pre-derived 20-byte pwdkey,
  returns the 64-byte AES256 master key that unlocks every `CryptProtectData`
  blob owned by that SID (Chrome cookies, Wi-Fi / RDP / VPN creds,
  Credentials vault, Outlook profiles). New module
  `cli/src/attacks/dpapi_mk.rs` (~150 LOC) with a 5-stage `StageChecklist`.
  Sibling crate `dpapi-offline` bumped 0.1.0 → 0.1.1 as the enabler (see
  Deps note below); ADhammer's verb wraps `dpapi_offline::unlock_masterkey`
  which tries standalone SHA1 → domain MD4 → Protected-Users
  PBKDF2-SHA256 automatically. Live-validated end-to-end on 2026-08-30
  against a Server 2025 domain Administrator masterkey (<dc-ip> /
  <dc> corp): output matches impacket 0.14 `dpapi.py masterkey` byte-
  for-byte across all three pre-key paths.

### Added — Phase B/C/D/F: already-implemented primitives doc-named to plan

- **WS-PSEXEC / WS-ATEXEC / WS-WMIEXEC** (`attack exec` / `atexec` / `wmiexec`) —
  three lateral RCE channels (SVCCTL / MS-TSCH / DCOM `Win32_Process.Create`)
  with distinct host telemetry footprints. **WS-WMIEXEC moved from
  `[SEALED-BLOCKED]` (Phase F) to LIVE (Phase B)**: existing
  `dcerpc::dcom_wmi::wmi_exec` works without the cut WS-4-P2 sealed path;
  DCOM ACTIVATION completes and `Win32_Process.Create` output is poll-read
  over C$.
- **WS-EVIL-WINRM** (`attack winrm`) — WS-Man over 5985 with NTLM + MS-NLMP
  message encryption; pass-the-hash via `--nt-hash`.
- **WS-DELEGATION-CAPTURE (PARTIAL)** (`attack unconstrained`) — LDAP-only
  recon of `TRUSTED_FOR_DELEGATION` hosts ships; the AP-REQ-parse
  capture listener is documented as follow-up work in the module header.
- **WS-SAM-SECURITY-DUMP** (`attack secretsdump`) — MS-RRP fast path
  (bootkey via class-name walk, no 15 MB hive downloads) + `reg save`
  fallback + SYSKEY offline decrypt through `adhammer_secrets`.
- **WS-NTLMRELAYX-SMB-LDAP** (`attack relay`) —
  `smb2_client::server::RelayConn::listen` + LDAP (Shadow Credentials /
  RBCD) / AD CS Web Enrollment (ESC8) / MS-ICPR (ESC11) forwarders.
- **WS-COERCE-SENDER** (`attack coerce`) — MS-RPRN / MS-EFSR / MS-DFSNM /
  MS-FSRVP senders; docstring points at WS-NTLMRELAYX as the paired
  listener for the full "coerce + capture" chain.
- **WS-LLMNR-POISON** (`attack poison`) — LLMNR (UDP 5355) + NBT-NS
  (UDP 137) lure that pairs with WS-NTLMRELAYX for the capture end.
- **WS-ESC8-END-TO-END** (`attack adcs-relay`) — dedicated NTLM-over-HTTP
  relay to AD CS Web Enrollment.
- **WS-DCSHADOW-DRSR** (`attack dcshadow`) — WS-2 DRSUAPI push path (works
  on Server 2019/2022/2025); LDAP path stays as fallback for ≤ 2016 but is
  live-verified dead on 2019+ (see [[dcshadow-ldap-dead-on-2019plus]]).

### Deferred to 1.4.9 (1 of 19)

- **WS-NTDS-OFFLINE.** Sibling `ese-parser` at v0.1 scope (668-byte header
  + random-access page read). B-tree walk / catalog decode / row+tag decode
  are v0.2 roadmap; downstream `ntds-parse` crate not published. Live
  DCSync already covers the same NT-hash + krbtgt + trust-key output.
  Slated as the 1.4.9 headline feature once ese-parser v0.2 lands.

### Dropped from plan

- **WS-SKELETON-KEY** — permanently cut, not deferred. LSA memory patch
  of lsass.exe on the DC has no unique operator value: WS-GOLDEN-TICKET
  already provides "log in as any user after DA" persistence with a
  better AV/EDR surface, and skeleton-key needs a per-Windows-version
  binary shim. Building it because it's on the list would be sunk-cost.
  Plan denominator drops 20 → 19.

### Fixed

- Three clippy regressions in `adhammer-kerberos` after the Phase A ship
  (unused `Cipher` re-export in `unpac.rs`, doc_lazy_continuation in
  `pac.rs`, `too_many_arguments` on `forge_ticket_with_timestamps` with
  explicit `#[allow]` + rationale).
- Mid-release commit chained `cargo clippy … | tail -3` and masked the
  strict-warning exit code (786e133); restored to unpiped in
  60ca37f with a note in the commit message.

### Removed

- **`check krb-seal` subcommand + `AesCts96Sealer` + rpc_seal RFC 3961/3962
  primitives.** WS-4-P2's live-DC probe of the AES256-CTS-HMAC-SHA1-96 sealer
  reached BIND_ACK byte-correct against Server 2025 but every wrap-token
  layout permutation tried (in 1.4.7 and again in 1.4.8) tripped the
  identical `SMB2 status 0xC00000AE (STATUS_PIPE_BUSY)` on the first opnum.
  Blind hypothesis-search on a binary DC response converges to nothing;
  closure requires a Windows-native → DC Wireshark capture over
  `\PIPE\lsarpc` under Kerberos-sealed to byte-diff against our output.
  Rather than ship the `[SCAFFOLDING]` label indefinitely, the code is cut.
  Git history preserves everything at tag `v1.4.7` and earlier for the day
  the capture lands. Deleted files: `cli/src/checks/krb_seal.rs`,
  `crates/kerberos/src/rpc_sealer.rs`, `crates/kerberos/src/rpc_seal.rs`.
  Also drops `aes = "0.8"` + `dcerpc` deps from `adhammer-kerberos`
  (the sealer was their only consumer). `check adcs` remains.

### Notes

- **Deps.** No new third-party deps this release. Sibling icedracon crates
  covered every wire path. **`dpapi-offline` bumped 0.1.0 → 0.1.1** (the
  WS-DPAPI-MASTER-KEY enabler, byte-oracle-validated on Server 2025 vs
  impacket 0.14).
- **Determinism.** Byte-identical scan output across Windows and Kali given
  the same DC state — unchanged from 1.4.7.
- **Coverage counting.** 73 unique attack surfaces total (58 pre-recon
  checks + 15 pre-existing attack verbs + 19-item capability plan − 4
  overlap between plan and pre-existing + 1 dropped SKELETON-KEY).

## [1.4.7] — 2026-08-29

The **"security-audit remediation + assurance-lane polish"** release. Every one of
the eight findings from the pre-ship tag-vs-main audit (2 P1, 5 P2, one stale
version) is closed and PTY-verified on Kali VBox against <dc> Server 2025 before
tag. Report gains two new coverage panels + a deterministic content hash for
audit-trail; interactive UX gains guardrails against silent password exposure.

### Security fixes (P1)

- **P1-A — hidden secret entry.** Four sites in the interactive wizard used
  `Input::new().interact_text()`, echoing keystrokes to the terminal (scrollback,
  tmux history, SSH logs): NT hash, `set-password` value, constrained-delegation
  password, AES256 key. Now use `Password::new().interact()` — dialoguer's hidden
  entry (`[hidden]` marker). Same primitive already backed the regular Password
  path; consolidated for parity. Live-verified in a Kali PTY: a 32-hex hash fed
  to the prompt never appears in the recorded stream.
- **P1-B — plaintext-LDAP downgrade requires explicit consent.** Prior behavior:
  if LDAPS:636 was unreachable, the wizard silently stored `ldap://<dc>:389`
  and the collector did a simple bind — sending the user's password OVER THE
  NETWORK IN THE CLEAR without any acknowledgement. Now: any downgrade prompts
  with hard security wording ("password sent unencrypted", "local listener can
  capture it"), defaults to No, and refuses to proceed unless the user
  explicitly says yes. Refusal errors with a specific fix hint (install ADCS
  or point `--url` at an LDAPS-capable DC).

### Quality fixes (P2)

- **P2-A — hex-alphabet validation on NT hash + AES256 key.** Prior length-only
  check accepted `32 * "Z"` as an "NT hash", producing a cryptic downstream bind
  failure. Now `validate_with` enforces `is_ascii_hexdigit` on every char.
- **P2-B — `NO_COLOR` respect on Spinner.** `Spinner::start` gated animation on
  `is_terminal()` only; `NO_COLOR=1` still got ANSI colors + cursor motion. Now
  falls through to the plain non-TTY start-line path when `no_color()` is true
  (consistent with every other color surface in `ui.rs`).
- **P2-C — deduped failure display.** `run_action_with_brief` renders a full
  failure card (checklist + outcome + reason + diagnosis + hint); the outer
  callers then also `ui::bad(e)`'d, painting one connection-refused as a wall
  of red across three renders. Inner render is now authoritative.
- **P2-D — strict clippy exit 0.** Three `needless_borrow` errors in the
  WS-CTRLMAP CI-gate tests (`describe(&id)` where `id: &'static str`) surfaced
  only under `--all-features`. Fixed to `describe(id)`.
- **P2-E — honest `-v/-vv/-vvv` docs + conditional banner tip.** Prior help text
  promised "wire-layer detail from dcerpc/smb2-client/ntlmssp" but a
  workspace-wide macro census shows **0 trace!, 2 debug!, 6 info!, 7 warn!** —
  the wire crates carry ~zero tracing today, so `-vvv` ≈ `-v` output. Rewrote
  help to describe actual current behavior + explicitly flagged wire-layer
  per-PDU tracing as a **1.4.8 track**. The CLI plumbing stays wired so the
  firehose lights up once the calls land. Banner tip in the interactive header
  no longer says "wire trace on" (lie) and only renders when `--quiet-interactive`
  is NOT set (the tip previously printed even in the state that opted out).

### New workstreams

- **WS-INT-VVV** — bare `adhammer` invocation with no subcommand auto-forces
  `-vvv` verbosity in a real TTY. `--quiet-interactive` opts out. See WS-KRB-TRACE
  for the tracing calls the auto-force now activates.
- **WS-KRB-TRACE** — `adhammer-kerberos` hot paths instrumented with
  `tracing::debug!` / `tracing::trace!` / `tracing::warn!`: `get_tgt` +
  `asktgt` (AS-REQ round-trip narration + byte counts + KDC error codes),
  `get_service_ticket` (TGS-REQ round-trip), sealer `seal_pdu` +
  `unseal_pdu` (WRAP-token assembly / verify with role + stub-len + seq).
  Redaction discipline audited: only identifier strings + byte lengths +
  sequence numbers + etypes emitted; never key bytes, ticket contents, or
  hashes. Turns `-vv` and `-vvv` from placebo (P2-E) into meaningful
  Kerberos wire narration on the crate we own. Wire-layer per-PDU tracing
  inside dcerpc/smb2-client/ntlmssp themselves stays 1.4.8-track (needs
  upstream pub cycles). **Windows note**: Git Bash / MSYS2 pipes silently
  swallow tracing_subscriber's stderr writes; run under cmd.exe /
  PowerShell / any Linux terminal to see the output (heads-up added to the
  `-v/-vv/-vvv` help doc).
- **WS-REDACT-TICKET** — `Tgt` and `ServiceTicket` grow manual `Debug` impls
  that redact `session_key`, `principal_key`, and every ticket + authenticator
  byte behind `<redacted N bytes>`; the `authtime`, `endtime`, `nonce`, `flags`,
  `sname` fields still print for debugging. Prior `#[derive(Debug)]` leaked
  session keys under `--debug`. Round-tripped through the test corpus.
- **WS-DEFENDER-DOC** — README gains a Windows install workaround for Defender
  quarantining `cargo build --release` outputs (add exclusion for the target
  directory + one-line PowerShell). Deals with the fresh-Windows-user first-hit
  frustration surfaced in 1.4.6 QA.
- **WS-OUT-ALL-STAGES** — `scan --out-all <dir>` now emits a proper
  StageChecklist entry (`✓ all-formats · <total_bytes> bytes`) covering all four
  written files instead of only counting the last format written.
- **WS-CTRLMAP** — in-house AD-pentest control-area + kill-chain taxonomy. Every
  one of the 60 registered check IDs carries ≥1 `ADP-NN` code (`ADP-01`..`ADP-30`
  fully documented in `docs/CONTROL_AREAS.md`) and one of six kill-chain phases
  (enumeration → initial-access → priv-esc → lateral-movement → persistence →
  domain-dominance). Report HTML gains two new panels ("Control-area coverage"
  + "Kill-chain coverage" in canonical lifecycle order). CI gate: any new check
  missing a code or phase fails `cargo test`. No third-party cert-body or
  methodology labels — neutral in-house identifiers so downstream consumers can
  cross-map to whatever framework they prefer.
- **WS-CLEAN-REPORT** — 0-findings "hardened bill of health" UX. Green
  assurance banner renders only when `findings.is_empty()`, sourced from the
  WS-CTRLMAP roll-ups ("N checks across K control areas and M kill-chain
  phases, no condition tripped") with a preconditions-not-met subtext for
  checks that couldn't fully exercise their target. **Report fingerprint
  footer** (always rendered): sha256 of the canonical JSON serialization +
  domain label — enables archive-by-hash, tamper spot-check, and baseline-diff.
  Determinism live-verified: byte-identical across back-to-back same-env runs
  including the embedded hash.
- **WS-4-P2 partial** — Filler-byte MIC zero + fault-mnemonic correction in the
  Kerberos RPC sealer. Documentation/code alignment fix (doc comment said
  "Filler, EC, RRC" but only EC + RRC were zeroed); does NOT close the sealed
  REQUEST fault (which is STATUS_PIPE_BUSY = 0xC00000AE, NOT PIPE_BROKEN as
  prior notes claimed). `check krb-seal` stays `[SCAFFOLDING]` + `hide_from_help`
  until the Windows-native Wireshark reference capture unblocks it (1.4.8).

### Dependencies

- **windows-sddl** bumped `0.1.1 → 0.1.2` to track the icedracon 2026-08-29
  windows-* wave (win32-min 0.1.3, windows-token / windows-scm / windows-lsa /
  windows-eventlog-native all 0.2.1, windows-sddl 0.1.2). Additive-only patch
  on that side; ADhammer picks up the latest fixes without semver churn.

### Gate

- `cargo fmt --all` clean.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` exit 0.
- `cargo test --workspace`: 266 passing (+17 from 1.4.6's 249).
- Live-DC scan: 29 findings / 58 checks / all three 1.4.7 report panels rendered;
  both Windows + Kali builds; back-to-back same-env determinism holds.
- PTY on Kali: hidden password entry confirmed; plaintext-LDAP consent + refusal
  path work as scripted.

## [1.4.6] — 2026-08-27

The **"proof on every line, graph on every report"** release. Every finding a scan
produces now carries three layers of proof — the interpreted evidence (WS-PROOF),
the ground-truth artifact, and the wire-level exchange that produced it — and any
new check that skips them fails CI (WS-PROOF-70 + WS-WPT strict gates). The HTML
report grows a full BloodHound-style principal graph with pan/zoom/click alongside
the existing attack-paths view. The interactive attack surface (six subcommands)
gets rich per-stage checklists that name the exact failing pipeline step.

- **WS-THEME** — HTML report ships with a light/dark toggle; both themes are legible
  (WCAG AA) and every element (SVG graph, coverage matrix, chips) themes via CSS
  tokens.
- **WS-PROOF-70** (three parts) — every one of the 58 registry checks carries a
  non-empty `evidence` and `impact` field; the CLI text summary emits `impact:` and
  `proof:` lines under every top finding; the coverage matrix row for a tripped check
  shows a `✓ proof` chip. Enforced by a CI gate test that walks `registry()` against
  a kitchen-sink fixture — a new check without evidence + impact fails `cargo test`.
- **WS-WPT — wire-proof transcripts on every finding** — every `Finding` gains an
  `exchange: Vec<WireExchange>` field (additive, `serde(skip_serializing_if =
  "Vec::is_empty")`). The LDAP collector records every search it runs and links each
  DN to the search that captured it; `run_all` auto-attaches the synthesized
  (Sent search + Recv count) exchange to every LDAP-passive finding — 50 of 58
  checks get wire proof without any per-check code change. Active probes (ESC8 HTTP,
  ESC-registry MS-RRP, SYSVOL SMB) record their own bespoke `Sent`/`Recv` frames at
  the probe site. Rendered as an expandable `<details>` block in HTML, collapsible
  section in MD, one-line `wire:` in txt, full array in JSON. Strict CI gate with
  an **empty legacy allowlist** — any future finding without wire proof fails the
  build.
- **WS-BHG — BloodHound-style principal graph** — new `<h2>Principal graph</h2>`
  panel below the WS-R1 attack-paths view. Tier-0 nodes on a horizontal centerline,
  neighbors on concentric rings (pruned to ≤250 nodes for legibility). Deterministic
  layout via a 32-slice integer cosine LUT so two scans of the same domain produce
  byte-identical SVG. Inline (~1 KB) vanilla-JS interaction layer: pan on mouse drag,
  zoom about cursor on wheel (clamped 0.4× – 4×), click a node to highlight neighbors
  and dim the rest, Escape clears. Self-contained — no d3, no CDN. Static SVG stays
  fully legible with JS off.
- **Rich stage checklists for six more attack subcommands** — `asktgt`, `gmsa`,
  `silver`, `golden`, `laps`, `ptt` (pass-the-ticket) now show per-stage progress
  and land `mark_current_failed` on the exact failing step. Same pattern already
  shipped for `spray`, `dcsync`, `roast`. The operator sees where the pipeline
  stopped instead of one opaque "execute action" line.
- **`Redacted<T>` secret-hiding newtype + `--verbose` / `--debug` tracing filters** —
  session credentials wrapped so `{:?}` prints `***`; verbose tracing surfaces every
  major step and debug adds wire-layer detail from `dcerpc`/`smb2-client`/`ntlmssp`
  without leaking `Redacted`-wrapped secrets to the debug stream.
- **End-of-run stage checklist card** — `scan`, `auto`, and interactive-mode
  operations render the same StageChecklist shape at exit.
- **LDAP first-touch UX** — step-by-step connect diagnostic with expanded error
  causes (TLS/cert, channel binding, reachability) so the first bind failure names
  the actual root cause instead of a generic hint.
- **WS-4-P2 sealed Kerberos RPC bind — primitives + BIND verified** — RFC 3961/3962
  crypto primitives, HMAC + subkey derivation, `AesCts96Sealer` implementation of
  `dcerpc::KrbSealer`. The BIND path is byte-correct against Windows Server 2025
  (BIND_ACK live-verified against <dc>). The sealed REQUEST WRAP-token layout is
  not yet finalized — the `check krb-seal` diagnostic subcommand is **hidden from
  `--help`** and marked `[SCAFFOLDING]`. Closure lands in 1.4.7 once a Windows-client
  → DC Wireshark capture is available. Downstream `ms-dcom` / `ms-wmi` fills are
  gated on the same closure.

Full changelog: **[CHANGELOG.md](CHANGELOG.md)** · release archive:
**[GitHub Releases](https://github.com/icedracon/adhammer/releases)**.

## [1.4.5] — 2026-08-26

The **"three new libs on crates.io"** release — carried the interactive menu
polish forward and shipped three brand-new standalone icedracon protocol crates
alongside the workspace.

- **Interactive menu now surfaces `attack dns`, `enum sccm`, `enum scom`** — the
  1.4.4 verbs were CLI-only; the guided front door now dispatches to them cleanly.
- **`auto` / guided bundle carries the full 58-check coverage matrix** — the
  exported `auto-report.{json,md,html,txt}` now shows "checked X, N tripped,
  M clean" (matching what `scan` already had in 1.4.4); the JSON artifact carries a
  `coverage[]` array of 58 rows.
- **[`ms-scmr`](https://crates.io/crates/ms-scmr) 0.1.0** — MS-SCMR (Service
  Control Manager Remote) client foundation. Pure-Rust remote-service management
  from Linux.
- **[`ccache-io`](https://crates.io/crates/ccache-io) 0.1.0** — MIT-Kerberos
  `ccache` + Windows `.kirbi` codec. Every Rust Kerberos toolchain finally has a
  shared interop format.
- **[`ms-bkrp`](https://crates.io/crates/ms-bkrp) 0.1.1** — MS-BKRP (BackupKey
  Remote Protocol). DPAPI master-key recovery for DFIR + post-DA persistence audits.
- **LDAP-failure diagnostics** — a failed bind names the actual cause (TLS/cert,
  channel binding, reachability), so first-touch setup from Kali or PowerShell is
  faster to debug.

Live-validated end-to-end against Server 2022 and Server 2025 DCs.

## [1.4.4] — 2026-08-26

The **"read the whole picture"** release. Every scan now ships a visual
control-path graph and a complete coverage matrix inline in the report — every
check appears with its status and evidence, not just the ones that fired. Adds
the last two carryover items from 1.4.3's Tier-1 Phase-3: `attack dns` (ADIDNS
write) and `enum sccm` / `enum scom` (Configuration Manager / Operations Manager
discovery). Also folds in a first-touch UX fix for LDAP connection failures so
operators see the actual cause, not a generic "unreachable" hint.

**Deferred to 1.4.5:** WS-4-P2 Kerberos sealed RPC bind (multi-day crypto work,
lands as `dcerpc 0.2.8` additive), WS-1-P3 MSSQL live validation, WS-2-P3
DCShadow live push, WS-8-P2 real PFX export on `attack shadowcred`.

### Report headlines

- **In-report BloodHound-style control-path graph.** Every HTML report includes
  a deterministic, self-contained SVG (`crates/report/src/graph_svg.rs`) — no
  external CDN, no JS runtime — laid out longest-path-first, byte-stable across
  runs (no clock, no RNG). Zero plumbing changes: the report was already carrying
  the graph subgraph in `top_paths`.
- **Full 58-check coverage matrix rendered in every report.** `scan` now uses
  `run_all_with_coverage()` and the report exposes each check's `id`, whether it
  fired, and how many findings it produced — a machine reader can tell "check
  ran clean" from "check wasn't run". Complements WS-PROOF (1.4.3): fired
  findings carry ground-truth evidence, absent ones now carry the negative signal.
  Registry stays at 58 checks; 71 = distinct finding-ID literals (one check like
  `VulnerableCertTemplates` emits `A-Esc1..16`).

### New attacks / enum

- **`attack dns`** — ADIDNS write over LDAP: `add-a` / `modify-a` /
  `tombstone` / `delete`, `--dry-run` default-safe, records placed under
  `DomainDnsZones` or `--forest ForestDnsZones`. Composes the
  `adhammer_collector::dns_record::build_a_record` helper that landed in 1.4.2.
- **`enum sccm` / `enum scom`** — Configuration Manager / Operations Manager
  discovery over LDAP. Absent container = clean output ("not present"), not a
  failure. Adds `Collector::search_subtree(base, filter, attrs) -> Vec<AdObject>`
  as the reusable generic subtree helper.

### Fixed

- `adhammer` interactive mode now diagnoses the actual reason an LDAP bind
  fails (untrusted cert, wrong credentials, wrong URL, unreachable host) instead
  of printing a generic hint. First-touch operators on lab DCs with self-signed
  certificates get a clear next step, not `Connection reset by peer`.

### Engineering

- 194 workspace tests / 0 failing (was 185, +9 new).
- `cargo fmt --all --check` and `cargo clippy --workspace --all-targets
  -- -D warnings` clean on the ship commit.
- MSRV unchanged (1.87). No new external dependencies.

## [1.4.3] — 2026-08-25

The **"prove it, cover it"** release. Extends the `1.4.2` trust-surface cleanup
with ground-truth evidence on every finding, a wider passive-detection registry,
and baseline diffing — on top of the interactive UX overhaul.

> **Live-validated 2026-08-25** against both `<lab-domain>` forests (Server 2025
> <dc> + Server 2022). `scan` produced evidence-backed findings (16/16 carry
> ground-truth evidence on each DC), the WS-19 baseline diff detected real deltas,
> the ESC-registry probe folded into scan, and `dcsync krbtgt` matched the
> known-good hash on both DCs. Offline gate green (`cargo test --workspace`,
> `clippy -D`). Tier-1 Phase-3 completions (sealed-bind, MSSQL/DCShadow live,
> `attack dns`, PFX export) are deferred to 1.4.4.

### Added

- **Ground-truth evidence on every finding (WS-PROOF).** Each `Finding` now
  carries structured `Evidence` (source + raw value) — the actual LDAP
  attribute, registry key, or wire status that substantiates it — rendered in
  the JSON, HTML, Markdown, and terminal reports, so a reviewer can verify each
  finding by hand instead of trusting the verdict.
- **Passive check registry expanded 41 → 56 (WS-COVERAGE), all evidence-backed.**
  Notable new rules: constrained delegation targeting a domain controller
  (`P-ConstrainedToDc`, Critical); broad principal directly in a Tier-0 group
  (`P-BroadInTier0`, Critical); Key Admins / Enterprise Key Admins membership
  (`P-KeyAdmins`); foreign/cross-forest and computer accounts in Tier-0 groups
  (`P-ForeignInPriv`, `P-ComputerInPriv`); cleartext `userPassword` /
  `unixUserPassword` (`A-CleartextSecret`); weak RSA certificate-template key
  size (`A-WeakCertKeySize`, ECC-aware); weak fine-grained password policy
  (`A-WeakFgpp`); password-like strings in `description`/`info`
  (`A-PasswordInDescription`); privileged accounts missing from a populated
  Protected Users (`P-AdminNotProtected`); plus constrained delegation, broader
  Kerberoastable/delegatable-admin coverage, key-credential-on-admin, and
  expired-LAPS detections.
- **Baseline diff (WS-19).** `scan --baseline <prior.json>` tags findings
  `NEW` / `RESOLVED` / `SEVERITY-CHANGED` by `(rule id, affected object)`
  against a prior scan. The JSON report gains a `baseline_diff` object; the
  HTML / Markdown / text reports gain a diff section and per-finding tags.
- **Auto runs the DC posture probe (WS-AUTOSCAN)** — the read-only
  security-posture probe now fires automatically inside an `Auto` run.
- **Wider auto-validation (WS-AUTOVAL)** — the guided flow now captures real
  PoC proof for more finding classes (e.g. Kerberoastable service accounts).

### Changed

- **Narrated Auto / Guided flow** — connection summary, named phases with
  elapsed timing, clearer clean/finding states, inline proof snippets, export
  choices, and a final run summary card.
- **Shell-safe prompts** — numbered menus now print controls inline, password
  prompts degrade to visible entry when hidden input is unavailable, and the
  non-Windows session-save refusal became an explicit three-way choice instead
  of a dead-end warning.
- **Single-attack framing** — interactive attack runs now show a compact
  preflight card plus timed success/failure framing so the operator sees the
  action, proof expectation, and likely next step before and after execution.
- **Structured-output safety preserved** — the interactive narrator stays on
  the human path while machine-readable flows keep their existing clean-output
  contract.

## [1.4.2] — 2026-08-24

Public-slot replacement for the yanked `1.4.1` line. Carries the local `1.4.1`
workspace payload forward under the `1.4.2` version and tightens the release
truth surface before publish.

### Changed

- **JSON contract** — `--json` now emits JSON-only stdout for attack / enum /
  dump flows. Human/progress output is captured into the evidence field instead
  of breaking downstream parsers.
- **Graph executor templates** — generated report/control-path commands now use
  real CLI flags for `attack gmsa`, `attack laps`, constrained delegation, and
  ESC1 enrollment context.
- **Password fallback consistency** — commands that still parsed `--password`
  as mandatory now accept `@file:`, `$ADHAMMER_PASSWORD`, and TTY prompt like
  the rest of the CLI.
- **Release truth pass** — README / VECTORS / local validation ledger now align
  with the actual local code and validation status instead of the stale 1.3.10
  public surface.

## [1.4.1] — 2026-08-24

The **"grandiozno"** feature release. 12 workstreams + 5 refactor passes.
Skips permanently-yanked 1.4.0 slot on crates.io. Live-validated against
Windows Server 2022 + 2025 DCs (both `<lab-domain>` forests).

### Added — feature workstreams

**WS-1 MSSQL** — `attack mssql` subcommand: TDS 7.4 over NTLM, `--query`,
comma-separated `--execute-as` chain (LIFO push, REVERT unwind on both
paths), `--database`, `--port`, `--tsv`. Requires `ms-tds 0.1.1`
(new `run_query` / `impersonate` / `revert_to_self` + SQL builders).
Row-content rendering waits on ms-tds ROW decoder.

**WS-2 DCShadow modern (DRSUAPI path)** — bypasses 2019+ LDAP
"system-owned attribute" hardening. `attack dcshadow --drsuapi
--prep <rogue-dsa>` (IDL_DRSAddEntry opnum 17), `--drsuapi --push
--target <sam> --attr <name> --value <val>` (IDL_DRSReplicaAdd
opnum 5 + AddEntry modify), `--drsuapi --cleanup`. LDAP-path prep
retained with "≤ Server 2016 only" doc note. Requires `ms-drsr 0.2.0`.

**WS-3 cross-forest `--foreign-sid`** — `attack golden --foreign-sid
<SID>[,<SID>…]` injects foreign SIDs into PAC's KERB_SID_AND_ATTRIBUTES
(MS-PAC 2.5, Attributes = 0x7). On a trusting forest with SID filtering
DISABLED, the KDC accepts the injected principal. Requires
`ms-pac-forge 0.1.3`.

**WS-4 Kerberos sealed bind primitives (Phase 1 only)** — dcerpc now
exposes `RPC_C_AUTHN_GSS_KERBEROS` (0x10), PDU framers
(`build_bind_auth_kerberos` / `build_auth3_kerberos` /
`build_request_sealed_krb`), an RFC 4121 `WrapToken` header codec,
and a `KrbSealer` trait. Phase 2 concrete `AesCtsHmacSha1KrbSealer`
+ `RpcTcp::bind_sealed_kerberos` wire deferred to 1.4.2. dcerpc 0.3.0
primitives stay unpublished until Phase 2 lands.

**WS-5 DACL Attacks II** — 5 new `attack abuse` actions extending the
DACL chapter to full CAPE coverage: `write-owner`, `write-dacl`,
`set-primary-group`, `gpo-link-modify`, `allowed-to-act` (alias of
write-rbcd). All Collector::read/write helpers hand-rolled without a
windows-sddl bump.

**WS-6 Shadow Credentials management** — `attack shadowcred --list`
(parse KEYCREDENTIALLINK_BLOB entries — DeviceId + created + usage +
source columns), `--remove <DeviceId>`, `--clear` (with `--yes` gate).

**WS-7 Password spray lockout protection** — `attack spray
--lockout-threshold N` + `--lockout-window <secs>`. Per-user sliding-
window failure counter; skip users that trip the guard; final tally
on run end.

**WS-8 UAC flag management** — new `AbuseAction::SetUacFlags`.
Comma-separated `--value` OR's bits into `userAccountControl`
(DONT_REQUIRE_PREAUTH / TRUSTED_FOR_DELEGATION /
TRUSTED_TO_AUTH_FOR_DELEGATION / DONT_EXPIRE_PASSWORD /
ACCOUNTDISABLE / PASSWD_NOTREQD). Live-verified on <dc>:
`0x00010200 → 0x00410200` with DONT_REQUIRE_PREAUTH. PFX export
deferred to 1.4.2.

**WS-9 Multi-format report output** — `scan --out <path>` now infers
`.md` / `.txt` formats. New `--out-all <dir>` writes all four
(`report.json` / `report.md` / `report.html` / `report-summary.txt`)
in one pass. Markdown has TOC + per-severity sections; plaintext
summary shows top-N findings (default 10). Zero new deps
(no chrono — hand-rolled Hinnant civil-from-days).

**WS-10 Composite attack-chain narrative** — new
`crates/report/src/composite.rs` cross-references findings post-scan
to emit English composite chains. 4 chains ship in 1.4.1
(Coercion + ESC8 → DA cert / ESC1 → PKINIT / MAQ + ESC8 → full relay /
DCSync + Shadow Cred → replicate). Rendered in JSON
(`composite_chains` array), HTML (top section), MD (`## Attack chains`),
and TXT summary. Extend as more checks land (SMB-signing check needed
for the other 6 chains).

**WS-11 Anonymous fingerprint mode** — `scan --anonymous` skips the
authenticated collection and runs port scan (12 ports) + null-session
SMB negotiate + raw UDP SRV query for `_ldap._tcp.dc._msdcs.<domain>`
+ RootDSE anonymous fingerprint. Live-verified against <dc>
(4 findings across 4 sources; all 4 report files written).

**WS-12 `adhammer setup krb5` — interactive krb5.conf generator.**
`adhammer setup krb5 --realm <REALM> --dc <IP>` (both optional; prompts
via dialoguer if missing; discovers DC via SRV if `--dc` not given).
Emits a working krb5.conf to `~/.krb5.conf` (Unix) or
`%APPDATA%\krb5.conf` (Windows). Prints the `KRB5_CONFIG=…` export line.

### Added — helper prep (CLI wiring in 1.4.2)

**WS-13 prep — `adhammer_collector::dns_record`** — public
`build_a_record()` DNS_RPC_RECORD builder (MS-DNSP 2.2.2.2.1) so
downstream users can build their own ADIDNS write tooling on it.
Full `attack dns` CLI (add-a / modify-a / tombstone / delete)
lands in 1.4.2.

### Changed — internal refactor (no CLI surface change)

- **arch-0** — `cli/src/main.rs` 5670 → 832 lines (−85%). 35 handlers
  extracted into `cli/src/{attacks,enums,dumps,checks}/` subtrees
  across 4 batches. Zero behavior change.
- **arch-1** — `cli/src/adcs_relay.rs` → `cli/src/attacks/adcs_relay.rs`
  for subtree consistency.
- **ux-0** — `SmbAuth` / `LdapAuth` / `OptAuth` `#[derive(clap::Args)]`
  structs flattened into 16 subcommand Args via `#[command(flatten)]`.
  Removes ~300 LOC dedup; `--help` surface byte-for-byte identical.
- **ux-2** — unified `--target` classifier + resolver helpers in
  `cli/src/target.rs`.
- **ux-7** — grouped interactive menu (Recon / Creds / Lateral /
  Persist / Session) with two-level Select + `← Back`.

### Compatibility notes

- **1.4.0 is permanently yanked on crates.io.** Numbering skips to 1.4.1.
- **MSRV stays at 1.87** (bumped in 1.3.10; no further bump in 1.4.1).
- **Sibling crate bumps required by 1.4.1:** `ms-pac-forge 0.1.3`,
  `ms-drsr 0.2.0`, `ms-tds 0.1.1` (all published on crates.io).
- **`dcerpc` stays at 0.2.x on crates.io for 1.4.1.** The 0.3.0
  Kerberos sealed-bind primitives (WS-4 Phase 1) ship together with
  Phase 2 concrete crypto in 1.4.2.

### Deferred to 1.4.2

- WS-1 Phase 3 live query (needs MSSQL Express install on 2025server1)
- WS-2 Phase 3 live DCShadow push (needs benign-attr capture-then-restore)
- WS-3 cross-forest positive validation (needs inter-realm trust — 1.4.2 WS-E lab)
- WS-4 Phase 2 (concrete AES-CTS-HMAC-SHA1-96 sealer + rpc bind wire)
- WS-8 Phase 2 (PFX export on shadowcred — real PKCS#12 out of scope)
- WS-13 `attack dns` CLI (helper prepped; CLI in 1.4.2)
- WS-14 `--allow-cross-trust` on `attack constrained` (needs cross-realm TGS plumbing)
- dcerpc 17 pre-existing clippy warnings cleanup (blocks dcerpc 0.3.0 publish)
- WS-F SCCM + SCOM enum, WS-G ADIDNS DELETE, WS-H krb5.conf enhancements

### Carry-over detail from late 1.3.10 stabilization
  extending the DACL-write chapter to full CAPE coverage:
  - `write-owner` — rewrite Owner SID in `nTSecurityDescriptor`
    (SD_FLAGS-controlled read, in-place owner splice, write-back).
  - `write-dacl` — prepend a GENERIC_ALL allow-ACE for `--value` at DACL
    position 0. Hand-rolled ACE builder + DACL splice (no `windows-sddl`
    change needed).
  - `set-primary-group` — write `primaryGroupID` to a RID (numeric) or
    a group's `objectSid` last sub-authority (sAMAccountName resolution).
  - `gpo-link-modify` — append `[LDAP://cn={GUID},cn=policies,cn=system,
    <base>;0]` to an OU's `gPLink`.
  - `allowed-to-act` — alias of `write-rbcd` (same
    `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute, red-team naming).
- **Global `--dry-run` on `attack abuse`** — every write action (new + existing)
  now gates on `--dry-run`, printing `[dry-run] would write attribute=… target=…
  value=…` (SDs as hex) and returning before any `Collector::modify_*` /
  `write_binary` call. Safe against a live DC.
- **`Collector::read_binary` / `read_text` / `modify_replace`** — read a
  single binary attribute (SD_FLAGS-controlled base read for
  `nTSecurityDescriptor`), read a text attribute, and Replace a single-value
  text attribute — supporting the new DACL / `primaryGroupID` / `gPLink` flows.

## [1.3.10] — 2026-08-23

Hardening + UX pass driven by an outside multi-agent code review that
surfaced 37 findings; 33 landed in this release (P0 + P1 + most P2). No
new attack surface, no wire-format changes — a "trust me on the wire"
maintenance release.

### Added
- **`--password @file:/path/to/pw`** — read the password from a file
  (trailing `\r\n` trimmed) instead of passing it on argv. Applies to
  every subcommand that takes `--password`.
- **Interactive password prompt** — when `--password` is omitted, no
  `$ADHAMMER_PASSWORD` env var is set, and stdin is a TTY, the CLI now
  prompts for the password with echo off (via the existing dialoguer
  dep — no new dependency).
- **`scan --out <path>`** — write the report to a file with format
  inferred from the extension (`.json`, `.html`), instead of only stdout.
- **`--yes` on bulk destructive actions** — `attack dcsync --all` and
  `attack samr --dump-secrets` now require `--yes` (or a non-TTY stdin)
  to run non-interactively. `--limit N` also added to `dcsync --all` to
  bound blast radius during a run.

### Changed
- **`attack pth` → `attack ptt`** — the subcommand does pass-the-ticket
  (S4U-based), not pass-the-hash. `pth` remains as a hidden alias so
  existing scripts keep working; it just doesn't show in `--help`.
- **Typed value_enums on three CLI flags** — `attack coerce --pipe`,
  `attack abuse --action`, and `attack relay --target` now reject
  unknown values at parse time with the accepted set instead of
  running past an LDAP/SMB connect only to bail late. `--help` now
  renders per-value docstrings under each flag.
- **Cleartext session refuse-by-default** — on non-Windows hosts where
  DPAPI is unavailable the session file would previously silently write
  in cleartext. It now refuses unless `ADHAMMER_ALLOW_PLAIN_SESSION=1`
  is explicitly set (lab use). Windows behaviour is unchanged
  (CryptProtectData wrapping stays default).
- **Session file created 0600 atomically on Unix** (`O_CREAT|O_EXCL`
  + mode 0600) — closes the TOCTOU window where the file briefly
  existed at umask default before permissions were tightened.

### Fixed
- **DRSUAPI wire hardening** — three bounded-alloc preflights
  (`ptmc`/`amc`/`vmc`) against the remaining stub with 12/12/8-byte
  per-entry sizes, plus a panic-safety fix in `read_dsname_rid`
  (SubAuthorityCount validated to 1..=5, buffer read uses
  `.get(off..off+4).ok_or_else(...)` instead of unchecked slice +
  `unwrap`). Regression tests cover zero-count and oversized-count
  inputs and assert no panic.
- **Registry hive `ri` recursion** — the subkey walker was
  recursive with no cycle guard, so a crafted hive could stack-overflow
  or spin forever on a cyclic `ri` list. Rewritten as an iterative BFS
  with a `HashSet<u32>` visited set and a `MAX_VISITED = 65_536` cap.
- **Kerberos non-ASCII inputs no longer panic** — `krb_string`,
  `principal`, `build_as_req`, `build_as_req_etype`, and `build_tgs_req`
  all return `Result` and reject non-IA5String (non-ASCII) input at the
  boundary instead of panicking inside `picky-asn1`. RFC 4120 requires
  IA5String for principal components. Regression tests cover Cyrillic
  and Chinese input.
- **Guided-mode credential leak in reports** — the "here's the exact
  command I ran" line printed in `adhammer` guided mode was leaking
  `--password`/`--nt-hash`/`--*-aes256` values into the on-disk
  transcript. `redacted_cmd()` now redacts 13 sensitive flag names
  before rendering. 4 unit tests cover the redaction.

### Security
- **`$ADHAMMER_PASSWORD` env-var fallback** on every `attack` handler
  and on the three `enum sessions|wkssvc|hku` handlers when
  `--password` is unset — CI can now inject the credential without
  writing it to argv. Also threaded through the `abuse` handler's
  `Option<String>` variant.
- **`@file:PATH` password refs + TTY prompt** (see Added) close the
  argv-leak vector completely for interactive use. Live-validated
  against Windows Server 2025 with a real DA credential on
  `attack dcsync`, `attack coerce`, and `enum sessions`.

### Refactor (internal — no CLI change)
- ADCS ESC registry decision layer (~230 LOC) moved from
  `cli/src/esc_registry.rs` into the reusable
  `adhammer_checks::esc_registry` module; the CLI file is now a thin
  transport wrapper. Enables downstream consumers of the checks crate
  to reuse the ESC6/7/10/11/16 decision code.

### CI
- Clippy is now gated as `-D warnings` (was `|| true`).
- Test matrix expanded to Ubuntu + Windows + macOS.
- MSRV verify job reads `rust-version` from `Cargo.toml` and pins the
  toolchain accordingly.

### Docs
- CHANGELOG backfilled with entries for 1.3.1 through 1.3.9 (previously
  only the most-recent release was documented).

## [1.3.9] — 2026-08-20

### Added
- **Session-hunt trio** — three complementary "who is on this box" primitives:
  `enum sessions` (MS-SRVS `NetrSessionEnum`, incoming SMB sessions),
  `enum wkssvc` (MS-WKST `NetrWkstaUserEnum` level 1, logged-on users — needs
  local admin), `enum hku` (MS-RRP registry walk over `\winreg` returning the
  S-1-5-21 SIDs of loaded profile hives — often works without local admin).
  Dedup + machine-account filter on by default.
- **Global `--json` envelope** on every `attack`/`enum`/`dump` subcommand — output
  wraps in an `AttackResult` envelope that pipes cleanly into `jq` and CI.
- **DPAPI-encrypted saved sessions on Windows** — `~/.config/adhammer/session.json`
  uses `CryptProtectData` with an `ADHS` magic header; `--old` reuses cached creds,
  `--no-save` keeps them off disk.
- **ADCS scan pack** — `scan` now runs ESC6, ESC7, ESC8, ESC10, ESC11, ESC16 as
  part of the default sweep via MS-RRP `\winreg` probes plus an HTTP probe for
  ESC8 web enrollment.
- New `dcerpc` modules: `wkssvc` (`NetrWkstaUserEnum`) and `rrp::logged_on_sids`
  (HKU walk).

### Fixed
- **Wire-stack bounded-alloc audit** — every attacker-controlled `u32` that fed
  `Vec::with_capacity` in the wire decoders is now preflighted against the
  remaining stub:
  - `srvsvc::decode_session_enum` — `entries_read × 16` preflight.
  - `rrp::decode_query_info_class` — `actual × 2` preflight.
  - `rrp::decode_enum_key` — `actual × 2` preflight.
  - `wkssvc::decode_wksta_user_enum` — `entries_read × 16` preflight.
  Regression tests feed `0xFFFFFFFF` and assert `RpcError::Protocol`. Requires
  `dcerpc 0.2.5`.

### Live-validated
Full stack against Windows Server 2022 and Server 2025 DCs.

## [1.3.8] — 2026-08-18

### Added
- **DCShadow phase-1 prep** — `attack dcshadow --prep <name>` registers a rogue
  `nTDSDSA` object under Configuration NC (idempotent; safe to re-run after
  partial failure). `attack dcshadow --cleanup <name>` removes it. Full push
  (phase 2) is not yet implemented. **Note:** the LDAP path is blocked by
  Server 2019+ "system-owned attribute" hardening; the docstring on the
  subcommand carries that caveat. Server 2016 and older accept the LDAP path.
- `Collector::delete_object` — LDAP delete primitive that DCShadow cleanup
  uses; also fills a general-purpose gap in the collector.

### Fixed
- Requires `dcerpc 0.2.4` — wire stack hardened against three bounded-alloc
  vectors uncovered in review of the incoming external PR (srvsvc + two rrp
  sites).

## [1.3.7] — 2026-08-16

### Added
- **AD CS active pack extension** — `attack certipy` (renamed to
  `attack icpr-esc1` in 1.3.10) gains `--esc` switch:
  - ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 SAN injection (live-validated).
  - ESC15 — EKUwu / CVE-2024-49019 Application Policies (live-validated).
  - ESC3 — Enrollment Agent → on-behalf-of (offline test passes; live needs
    EA cert setup).

### Fixed
- **4 library security patches** ship as pinned deps:
  - `ms-icpr 0.1.2` — fix `esc3.rs` PKIData `[0]` IMPLICIT vs EXPLICIT tagging
    (Windows CAs were rejecting the request shape).
  - `ms-pac-forge 0.1.2` — bounded-alloc preflight in `parse_pac` (caps
    attacker-controlled `c_buffers u32` at `(pac.len() - 8) / 16`).
  - `ntlm-relay 0.1.2` — drop duplicate `Host` / `Connection` / `Content-Length`
    headers on `certsrv` send sites.
  - `ms-csra 0.1.1` — delete broken `GetCAProperty` path (opnum 3 was
    `SetExtension`, not `GetCAProperty`); expose only `GetConfigEntry` on
    `ICertAdminD2` opnum 44.

### Pulled
- `enum ca-config` command — `ICertAdminD2` UUID + opnum 44 rejected by live
  <dc>; needs Wireshark trace of a real `certutil -config` before re-adding.

## [1.3.6] — 2026-08-15

### Fixed
- Fix #3 (assorted patches rolled in).

## [1.3.5] — 2026-08-15

### Changed
- Workspace version bump + README refresh — no user-visible functional change;
  clears drift after the pre-1.4.0 revert.

## [1.4.0] — 2026-08-13 (YANKED)

Yanked on crates.io. Version number **retired**; the next major bump will be
`1.4.1`. Content was rolled back by commits `219a415` + `e5a8163` before
downstream users saw a working release.

## [1.3.4] — 2026-08-13

### Fixed
- `check adcs` returned 0 templates because `Collector` `ATTRS` missed the
  `msPKI-Cert-Template-OID` required by `ms-crtd`. Live-validated fix.

## [1.3.3] — 2026-08-09

### Added
- Wire ADhammer onto `ms-crtd` + `ms-icpr` + `ms-gkdi` — the AD CS ESC rule
  pack + `dump laps` / `dump gmsa` / `attack certipy` land in the CLI.

### Fixed
- CI fix for `[patch.crates-io]` — CI was picking up path-deps that don't
  exist for CI users.

## [1.3.2] — 2026-08-09

### Changed
- Consume `ms-pac-forge 0.1.1` from crates.io + wire onto the 17-crate
  icedracon foundation set (all extracted from adhammer, now published
  standalone). Adhammer is now a workspace on top of published protocol
  crates, not a monorepo.

## [1.3.1] — 2026-08-06

### Fixed
- BadSuccessor (Server 2025 dMSA) bug fix.

### Changed
- Consume `smb2-client 0.2.1` — brings `TCP_NODELAY` win on the SMB transport;
  measurable latency drop on many-small-PDU workloads (RPC-heavy scans).
- Benchmarks refreshed against the new transport perf.

## [1.2.0] — 2026-08-02

### Added
- **WMI / DCOM remote execution** (`attack wmiexec`) — a from-scratch MS-DCOM + MS-WMIO stack:
  `RemoteCreateInstance` activation → OXID-binding resolve → object-ORPC (`PFC_OBJECT_UUID`) →
  `IWbemLevel1Login::NTLMLogin` → `IWbemServices::ExecMethod Win32_Process.Create`. Runs an arbitrary
  command detached under WmiPrvSE, captures output over C$; **password or pass-the-hash**. No service
  or scheduled task (distinct host telemetry from `exec`/`atexec`). Live-verified vs a Windows DC.
- **Hygiene checks → 41 total** — privileged-account, stale-object and password-policy rules
  extending the base hygiene rule set.
- **`enum esc`** — AD CS ESC6/7/10/11/16 over a from-scratch MS-RRP remote-registry client (takes ESC
  coverage to 15/16); **`enum posture`** — LDAP signing / channel binding / Spooler relay-enablers.
- **`attack zerologon`** — CVE-2020-1472 **safe detection** (never resets the machine password).
- **SOCKS5 pivot** (`--socks`) routing all outbound TCP — SMB, RPC/DCSync, LDAP collection, KDC, WinRM,
  and the network sweep — through a proxy with proxy-side DNS.
- **Legacy-DC support matrix** — live-validated on Server 2012 R2 / 2016 / 2019 / 2022 in addition to
  fully-patched 2025 (golden ticket KDC-accepted on every version).
- **Guided exploitation** (`adhammer auto`, + interactive "Guided" menu item) — scan → correlate
  findings → for each weakness **ask the operator "validate + capture a PoC?"** → run the matching
  attack (Kerberoast, DCSync, gMSA read, AD CS ESC1) → capture the exact command + output as
  evidence → write a **Markdown assessment report**. Declined and non-auto-validatable findings are
  still documented in the report (marked not-exercised), so it's the complete picture. Colored,
  severity-coded terminal output; `--yes` runs unattended. Live-validated vs Server 2025 (report
  captured a real DCSync krbtgt-hash PoC).
  - **Proof-based validation:** a finding is marked "validated" only when the specific evidence is
    present (an actual `$krb5tgs$`/`$krb5asrep$` hash, a replicated `krbtgt` secret, an `ISSUED`
    cert), checked against the full output — otherwise "attempted." No exit-code false positives.
  - **Opportunistic active checks** beyond the passive scan: LAPS local-admin read and AD CS ESC8
    web-enrollment probe, added to the report only when a weakness is confirmed (live-validated: a
    seeded LAPS password was recovered into the PoC). Coercion/relay deferred (need a capture listener).

### Changed
- **TLS backend is now a Cargo feature — rustls by default.** The default build uses rustls with
  bundled AWS-LC (no `openssl-sys` or system TLS library), so it cross-compiles and static-links
  (a fully static `x86_64-unknown-linux-musl` binary). The native-TLS build selects the
  OpenSSL/Schannel backend for legacy DCs whose LDAPS certs use SHA-1 handshake signatures.

### Fixed
- **SOCKS pivot now covers LDAP collection** — ldap3 owns its own connect, so a local forwarder
  bridges it through the proxy (the `--socks` help claimed LDAP coverage that the collector bypassed).
- **S4U / service-ticket etype robustness** — `get_service_ticket` offers RC4 alongside AES256 (an
  overpass-the-hash TGT is RC4); `pa_for_user` rejects a non-AES256 TGT key with a clear error.

### CI
- **Release workflow** — cross-compiled binaries (x86_64 linux-musl static / linux-gnu / windows-msvc,
  aarch64 macOS) built and attached to the GitHub release on tag push.

## [1.1.0] — 2026-07-29

### Added
- **AD CS audit ESC5 / ESC14 / ESC15** — three new passive (LDAP-only) certificate-services checks:
  ESC5 (broad-principal Write/Owner over a CA object → PKI reconfiguration), ESC14 (weak explicit
  `altSecurityIdentities` mapping — Subject-only / Issuer+Subject / RFC822), and ESC15 / EKUwu
  (CVE-2024-49019 — any enrollable schema-v1 template allows application-policy injection). Takes
  ADhammer's ESC coverage to 10/16. ESC14 + ESC15 live-validated vs Server 2025 (ESC15 on the lab's
  v1 templates; ESC14 on a seeded weak mapping). ESC6/7/10/11/16 remain (need a CA/DC registry read).
- **AD CS enumeration + ESC8 detection** (`enum adcs`) — list enterprise CAs (name + host) from the
  Configuration NC, then actively probe each CA's `http://<host>/certsrv` web-enrollment endpoint:
  a cleartext NTLM/Negotiate 401 is flagged as ESC8 (relayable — no TLS ⇒ no channel binding). ESC8
  is relay-only so it can't be decided from the passive LDAP snapshot; this is the active check.
  Classifier unit-tested; live-validated vs Server 2025 (CA discovered; ESC8 negative without web
  enrollment, positive once the Web-Enrollment role is present). ESC11 (unencrypted ICPR) detection
  is noted as a follow-up (needs a CA config read).
- **ADIDNS enumeration** (`enum dns`) — adidnsdump-equivalent: read every AD-integrated DNS zone
  and record from the `DomainDnsZones`/`ForestDnsZones` (and legacy `System`) partitions over LDAP,
  with a from-scratch `DNS_RPC_RECORD` parser (A/AAAA/CNAME/NS/SOA/SRV/MX/TXT/PTR; unknown types as
  hex). Flags wildcard (`*`) nodes — an ADIDNS/mitm6 name-hijack surface — and tombstoned records.
  Interactive menu entry. Live-validated vs Server 2025 (zones + all record types + wildcard).
- **WinRM exec** (`attack winrm`) — run commands over WS-Management (5985/HTTP) with NTLM auth
  and MS-NLMP message encryption ("SPNEGO session-encrypted" multipart), on a from-scratch raw-TCP
  HTTP client (no external WinRM/HTTP stack). Full shell lifecycle (Create → Command → Receive
  loop → Signal → Delete), stdout/stderr capture, exit-code propagation, and pass-the-hash
  (`--nt-hash`). Quieter than SVCCTL — no 7045 service-install event. Interactive menu entry added.
  Live-validated vs Server 2025 (password + PtH, stdout/stderr, exit codes).
- **Session hygiene** — top-level `--no-save` (never write creds to disk) and a "Wipe saved
  session" interactive menu item, for use on a client/engagement box.
- **LAPS read** (`attack laps`) — recover local-administrator passwords over LDAPS. Reads both
  legacy Microsoft LAPS (`ms-Mcs-AdmPwd`, cleartext) and Windows LAPS (`msLAPS-Password`, JSON);
  `--target <HOST$>` for one host or omit it to sweep every computer whose LAPS attribute you can
  read. The DPAPI-NG-encrypted `msLAPS-EncryptedPassword` is surfaced but not yet decrypted.
  Interactive menu entry added. Live-validated vs Server 2025 (Windows LAPS, plaintext mode);
  degrades cleanly to "no LAPS readable" on DCs without the LAPS schema. First ROADMAP v1.1 item.

## [1.0.1] — 2026-07-29

### Fixed
- **Scan/roast/all LDAP actions failed on real DCs with a bare username** (`administrator`) —
  a bare sAMAccountName is rejected by simple_bind (rc=49, `data 52e`). The collector now reads
  the domain from RootDSE and auto-qualifies a bare name to a UPN (`user@domain`); anything
  already qualified (`DOMAIN\user`, UPN, full DN) is untouched. Bind errors now name the identity
  tried and suggest the qualified form instead of a bare "bind failed". Verified live vs Server 2025.
- **Interactive network sweep defaulted to `10.0.0.0/24`**, which sweeps an empty range on most
  engagements. It now defaults to the DC's own /24.

## [1.0.0] — 2026-07-28

First stable release. A single Linux-native Rust binary that both **audits** Active Directory
and **exploits** it, on a from-scratch DCE/RPC · NTLM · SMB2 · Kerberos stack. Every offensive
capability below is live-validated end-to-end against a fully-patched **Windows Server 2025** DC.

### Audit
- 33 checks across four AD hygiene categories (privileged accounts, trusts, stale objects,
  anomalies), with per-finding MITRE ATT&CK mapping.
- In-process control-path graph (reverse-Dijkstra to Tier-0); works as a
  low-privileged user via the LDAP `SD_FLAGS` control.
- BloodHound CE ingest bundle export (`scan --bloodhound`).
- SYSVOL / GPP cpassword (MS14-025) and GptTmpl.inf policy analysis.

### Offense (live-validated vs Server 2025)
- **Roasting** — AS-REP and Kerberoast (RC4 13100 + AES 19700); requests RC4 **and** AES so
  AES-only services still yield a ticket.
- **Password spray** + user/AS-REP-roastable enumeration.
- **LDAP-object abuse** — add-spn, add-member, set-password, write-rbcd, Shadow Credentials
  (`msDS-KeyCredentialLink`).
- **RBCD** and **constrained delegation** — full S4U2Self → S4U2Proxy chains.
- **Shadow Credentials PKINIT** — key-trust TGT, incl. the Server 2025 `paChecksum2`
  (SHA-256 over the KDC-REQ-BODY) requirement.
- **Coercion** — PetitPotam / MS-EFSR and PrinterBug / MS-RPRN.
- **DCSync** — single-object and full-domain, over sealed DRSUAPI; extracts NT hashes **and**
  Kerberos keys (AES256/128, RC4, and Server 2025's RFC 8009 AES-SHA2 etypes 19/20).
- **Golden / silver tickets** — from-scratch PAC (`KERB_VALIDATION_INFO` NDR + SERVER/KDC
  signatures + `PAC_REQUESTOR`/`PAC_ATTRIBUTES` for KB5020805). Forged Domain-Admin TGT accepted
  by a fully-patched 2025 KDC.
- **Pass-the-ticket** — Kerberos AP-REQ over SMB2 (GSS/SPNEGO); run commands as the impersonated
  identity. Verified: forged ticket → `NT AUTHORITY\SYSTEM` on the DC, from Kali.
- **Pass-the-hash** — `--nt-hash` on exec/secretsdump/enum.
- **Overpass-the-hash** — RC4-HMAC AS-exchange turns an NT hash into a Kerberos TGT.
- **RC4 golden/silver** — `--rc4` (KERB_CHECKSUM_HMAC_MD5 PAC signatures) for RC4-enabled
  (Server ≤2022) DCs.
- **Exec / secretsdump** — SVCCTL LocalSystem RCE with `C$` output capture; offline SAM/LSA/DCC2
  from reg-saved hives.
- **gMSA read**, **AD CS ESC1**, **NTLM relay** (SMB → LDAP shadow-cred), **capture/poison**
  (NTLMv2 → hashcat, LLMNR/NBT-NS).

### Protocol stack — published as standalone crates
Extracted from this repo as reusable MS-* protocol crates:
[`windows-sddl`](https://crates.io/crates/windows-sddl),
[`ntlmssp`](https://crates.io/crates/ntlmssp),
[`smb2-client`](https://crates.io/crates/smb2-client),
[`dcerpc`](https://crates.io/crates/dcerpc). ADhammer consumes them.

### Interface
- Guided interactive TUI (`adhammer`): user → password/NT-hash → domain → DC, then all 21
  actions; golden/silver/pth auto-fetch the key (DCSync) and domain SID (LSAT) from the session.
- Power-user subcommands: `scan`, `enum {samr,lsa,net}`,
  `attack {roast,spray,abuse,coerce,rbcd,constrained,dcsync,exec,secretsdump,gmsa,esc1,golden,silver,pth,asktgt,capture,poison,relay}`.

### Quality
- ~110 tests across the workspace + extracted crates (spec vectors + round-trips), a live-DC
  integration harness, and GitHub Actions CI. Zero clippy/build warnings. Parser fuzzing.

### Known limitations
- Live validation is against Server 2025 only; the 2016/2019/2022 matrix is not yet recorded.
- RC4 golden→TGS completion needs an RC4-service DC (≤2022); on 2025 the forged RC4 TGT is
  accepted but the service ticket is refused (KDC policy).
- BloodHound export is confirmed to ingest + analyze in **BloodHound CE** (the domain loads as a
  queryable graph); not yet exercised across every edge type.
- Open vectors (roadmap): noPac, Zerologon, ADCS ESC5–11, DCShadow, LAPS, trust-key dumping —
  see [VECTORS.md](VECTORS.md).

Authorized testing / research / education only — see [SECURITY.md](SECURITY.md).
