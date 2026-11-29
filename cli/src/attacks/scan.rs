//! `scan` — flagship passive audit: LDAP collect → control-path graph → checks →
//! scored report. Owns `ScanArgs` (embedded by `DcshadowArgs`, reused as-is by
//! `attack roast` and `attack unconstrained`) and the `config(&ScanArgs)` LDAP-
//! config helper.

use adhammer_collector::{Collector, LdapConfig};
use adhammer_graph::ControlGraph;
use adhammer_report::{Report, RiskConfig};
use anyhow::{Context, Result};
use clap::Parser;

use crate::enums::net::esc8_probe;
use crate::{esc_registry, ui};

#[derive(Parser)]
pub(crate) struct ScanArgs {
    #[command(flatten)]
    pub auth: crate::shared_args::LdapAuth,
    /// Base DN (defaults to RootDSE defaultNamingContext)
    #[arg(long)]
    pub base_dn: Option<String>,
    /// Output format for `scan`: `json` (default), `html`, `md`, `txt`,
    /// `xlsx`, or `ndjson` (1.6.1). When `--out <path>` is set the format is
    /// auto-inferred from the file extension (`.json` / `.html` / `.md` /
    /// `.txt` / `.xlsx` / `.ndjson` / `.zip` → BloodHound-CE bundle); this
    /// flag overrides that inference. `xlsx` requires `--out` (refuses to
    /// dump a binary workbook to stdout). `ndjson` is one JSON object per
    /// line (`scan.header` + one `finding` event per finding) sized for SIEM
    /// / `jq -c` / log-pipeline consumption.
    #[arg(long, default_value = "json", value_parser = ["json", "html", "md", "txt", "xlsx", "ndjson"])]
    pub format: String,
    /// Write the report to `<path>` instead of stdout. Format is inferred from
    /// the extension: `.json` → JSON, `.html` → HTML, `.md` → Markdown,
    /// `.txt` → plaintext summary, `.zip` → BloodHound-CE ingest bundle. Pass
    /// `--format` to override the inference. Tracing / diagnostics still go
    /// to stderr, so stdout stays capture-clean for scripting.
    #[arg(long)]
    pub out: Option<String>,
    /// Write ALL four report formats (json + md + html + txt summary) into
    /// `<dir>` in a single pass: `report.json`, `report.md`, `report.html`,
    /// `report-summary.txt`. Complements `--out <path>` (single-file); pass
    /// only one of the two.
    #[arg(long, value_name = "DIR")]
    pub out_all: Option<String>,
    /// Number of findings included in the plaintext `report-summary.txt`
    /// (highest-scored first). Only affects the plaintext emitter.
    #[arg(long, default_value_t = 10)]
    pub top_n: usize,
    /// Anonymous fingerprint mode — skip the authenticated LDAP collection and
    /// run port scan + RootDSE fingerprint + null-session SMB probe + SRV
    /// enumeration against the target. Useful as the first-touch step in an
    /// engagement before creds are available. No `--user` / `--password` is
    /// consulted; `--url` still selects the target host.
    #[arg(long)]
    pub anonymous: bool,
    /// KDC `host[:port]` for `roast` to actually AS-REP roast (omit = list candidates only)
    #[arg(long)]
    pub kdc: Option<String>,
    /// SYSVOL path for `scan` to hunt GPP cpasswords, e.g. \\corp.local\SYSVOL
    #[arg(long)]
    pub sysvol: Option<String>,
    /// SASL GSSAPI bind (signed LDAP over 389 via ambient Kerberos; needs `--features gssapi`)
    #[arg(long)]
    pub gssapi: bool,
    /// **Deprecated in favour of `--out <path.zip>`.** Also export the collected
    /// domain as a BloodHound .zip at this path (BloodHound CE ingest JSON;
    /// this exporter targets schema v5, both v5 and v6 loaders accept it).
    /// Slated for removal in 1.6.
    #[arg(long)]
    pub bloodhound: Option<String>,
    /// WS-19: compare this scan against a prior scan's JSON report at `<path>` and tag findings
    /// NEW / RESOLVED / SEVERITY-CHANGED (keyed by rule id + affected object). Adds a
    /// `baseline_diff` object to the JSON report and a "Baseline diff" section to md/html/txt.
    /// A missing or unparsable baseline is a warning, not a hard error — the scan still emits.
    #[arg(long, value_name = "PRIOR_JSON")]
    pub baseline: Option<String>,
    /// **1.4.8 WS-SCAN-ONLY-FILTER**: run only the named check(s). Comma-separated check ids
    /// from the 58-check registry (e.g. `--only P-KerberoastAdmin,A-Esc15-ms-crtd`). Empty =
    /// all checks (default). Unknown ids print a warning and are ignored. Composes with
    /// `--skip`. Enables the 0-vuln hardened-bill-of-health banner to be live-rendered when
    /// the selected set is known-clean on the target.
    #[arg(long, value_name = "CHECK_IDS", value_delimiter = ',')]
    pub only: Vec<String>,
    /// **1.4.8 WS-SCAN-ONLY-FILTER**: exclude the named check(s) from the run. Comma-separated
    /// check ids. Applied after `--only`. Unknown ids ignored with a warning.
    #[arg(long, value_name = "CHECK_IDS", value_delimiter = ',')]
    pub skip: Vec<String>,
    /// **1.5.1 G-20**: write recovered SYSVOL GPP cpassword plaintext to a 0600
    /// secure-artifact file at `<PATH>`. Off by default — the report only attests
    /// that the MS14-025 decrypt succeeded; pass this to land the actual secret
    /// for the engagement. Requires `--sysvol`.
    #[arg(long, value_name = "PATH")]
    pub gpp_dump_out: Option<String>,
    /// **1.5.2 UX-C parity**: accepted for CLI-muscle-memory parity with
    /// `doctor --domain` — `scan` discovers the realm from RootDSE, so this is
    /// a hint, not a target selector. Silently ignored except in `-v` narration.
    #[arg(long, value_name = "REALM", hide = true)]
    pub domain: Option<String>,
    /// **1.5.2 opt-in RustHound-CE collector.** Requires `--features rusthound-ce`.
    /// Runs RH-CE's `LdapOnly` collection over the same LDAP session ADhammer just
    /// bound (no re-auth), and writes a BloodHound-CE ingest ZIP at `<PATH>`.
    /// Cooperative with the existing exporter — the ADhammer `Snapshot`/graph/
    /// findings path is unaffected. See docs/PLAN_1.5.2.md.
    #[cfg(feature = "rusthound-ce")]
    #[arg(long = "rusthound-ce", value_name = "PATH")]
    pub rusthound_ce: Option<String>,
    /// **1.6.1 T5**: purple-mode — after the attack output, print the
    /// defender's side: Windows Event IDs generated, MITRE ATT&CK technique
    /// id, path to a shipped Sigma rule in `detections/`, and IOC / log
    /// pivot hints. Consumed by `attack roast` (via shared ScanArgs);
    /// `attack dcsync` + `attack esc1` carry their own `--purple` flags.
    #[arg(long)]
    pub purple: bool,
}

pub(crate) fn config(a: &ScanArgs) -> LdapConfig {
    LdapConfig {
        url: a.auth.url.clone(),
        bind_dn: a.auth.user.clone(),
        password: a.auth.password.clone(),
        base_dn: a.base_dn.clone(),
        insecure: a.auth.insecure,
        gssapi: a.gssapi,
        allow_plaintext_bind: a.auth.allow_plaintext_ldap,
    }
}

pub(crate) async fn esc_registry_probe(
    host: &str,
    domain: &str,
    user: &str,
    password: &str,
    ca_names: &[String],
) -> Result<Vec<adhammer_core::Finding>> {
    use dcerpc::rrp::RegistryClient;
    use smb2_client::SmbClient;

    // `\winreg` can transiently fail with STATUS_PIPE_NOT_AVAILABLE (0xC00000AC) — "no free
    // named-pipe instance right now" — when it is opened on the heels of the scan's heavy
    // LDAP/SMB traffic. (0xC00000AC is NOT STATUS_ILLEGAL_FUNCTION; that is 0xC00000AF.) The
    // standalone `enum esc` verb opens a cold pipe and almost always lands a free instance, so
    // the probe "works in isolation but is skipped mid-scan" — exactly the intermittent
    // ESC6/7/10/11/12/16 drop seen in the field. Retry the whole connect a few times with backoff,
    // re-establishing the SMB session each attempt so a half-open pipe never poisons the retry.
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let mut smb = SmbClient::connect(host).await?;
        smb.login(host, domain, user, password).await?;
        smb.tree_connect(&format!("\\\\{host}\\IPC$")).await?;
        match RegistryClient::connect(&mut smb, domain, user, password, host).await {
            Ok(mut reg) => {
                let mut all = Vec::new();
                for ca in ca_names {
                    all.extend(esc_registry::probe_esc_registry(&mut reg, ca).await);
                }
                return Ok(all);
            }
            // STATUS_PIPE_NOT_AVAILABLE: the endpoint is busy, not absent — back off and reopen.
            Err(e) if attempt < 4 && e.to_string().to_ascii_lowercase().contains("0xc00000ac") => {
                drop(smb);
                tokio::time::sleep(std::time::Duration::from_millis(300 * u64::from(attempt)))
                    .await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub(crate) async fn scan(a: ScanArgs) -> Result<()> {
    if a.anonymous {
        return scan_anonymous(a).await;
    }
    let mut checklist = ui::StageChecklist::new([
        "LDAP connect + collect",
        "control-path graph",
        "security checks",
        "composite chains + baseline diff",
        "write report",
    ]);
    let result = scan_impl(a, &mut checklist).await;
    match &result {
        Ok(()) => checklist.render("Scan stages"),
        Err(e) => {
            let brief = format!("{e:#}")
                .lines()
                .next()
                .unwrap_or("failed")
                .to_string();
            checklist.mark_current_failed(brief);
            checklist.render("Scan stages (failed)");
        }
    }
    result
}

async fn scan_impl(a: ScanArgs, checklist: &mut ui::StageChecklist) -> Result<()> {
    if let Some(d) = a.domain.as_ref() {
        tracing::info!(hint = %d, "--domain is a CLI-parity hint; realm comes from RootDSE");
    }
    let sp = ui::Spinner::start("collecting AD objects over LDAP");
    #[cfg_attr(not(feature = "rusthound-ce"), allow(unused_mut))]
    let mut collector =
        Collector::connect_with_method(&config(&a), a.auth.auth_method.into()).await?;

    // 1.5.2 opt-in: co-run RustHound-CE's LdapOnly collection over the same session
    // before we consume the Collector with `.collect()`.
    #[cfg(feature = "rusthound-ce")]
    if let Some(rh_out) = a.rusthound_ce.as_ref() {
        let realm = a
            .domain
            .clone()
            .unwrap_or_else(|| String::from("unknown.realm"));
        // H-E polish: if the operator handed us what looks like a filename
        // (`.zip`) rather than a directory, use its PARENT as RH-CE's output
        // dir and let RH-CE pick its own timestamped basename inside.
        let out_dir = if rh_out.to_lowercase().ends_with(".zip") {
            std::path::Path::new(rh_out)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("."))
        } else {
            rh_out.clone()
        };
        let opts = adhammer_bloodhound::rusthound_ce::AdapterOptions::new(realm, out_dir);
        match adhammer_bloodhound::rusthound_ce::run_over_shared_session(
            collector.ldap_mut(),
            &opts,
        )
        .await
        {
            Ok(zip_path) => {
                let size = adhammer_bloodhound::rusthound_ce::zip_size_bytes(&zip_path)
                    .map(|n| format!(" ({n} bytes)"))
                    .unwrap_or_default();
                ui::ok(&format!("BloodHound-CE ZIP written → {zip_path}{size}"));
                checklist.record_ok("rusthound-ce collect", format!("{zip_path}{size}"));
            }
            Err(e) => {
                tracing::warn!(error = %e, "rusthound-ce collect failed — continuing scan");
                checklist.record_ok("rusthound-ce collect", format!("skipped: {e}"));
            }
        }
    }

    let snap = collector.collect().await?;
    sp.done(&format!("{} AD object(s) collected", snap.objects.len()));
    checklist.record_ok(
        "LDAP connect + collect",
        format!("{} object(s)", snap.objects.len()),
    );
    tracing::info!(objects = snap.objects.len(), "collected");

    let graph = ControlGraph::build(&snap);
    let stats = graph.stats();
    let paths = graph.paths_to_tier0();
    checklist.record_ok(
        "control-path graph",
        format!(
            "{} node(s) · {} edge(s) · {} path(s) to Tier-0",
            stats.0,
            stats.1,
            paths.len()
        ),
    );
    // WS-R2: run every check with per-check coverage so the report can show the whole audit
    // surface (tripped vs clean), then flatten to the scored finding list the rest expects.
    // WS-SCAN-ONLY-FILTER: honor `--only` / `--skip` if the operator narrowed the run.
    let filter = adhammer_checks::CheckFilter {
        only: a.only.clone(),
        skip: a.skip.clone(),
    };
    let coverage_raw = adhammer_checks::run_all_with_coverage_filtered(&snap, &graph, &filter);
    let coverage: Vec<(&'static str, usize)> = coverage_raw
        .iter()
        .map(|(id, fs)| (*id, fs.len()))
        .collect();
    let mut findings: Vec<_> = coverage_raw.into_iter().flat_map(|(_, fs)| fs).collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.score()));
    let tripped = coverage.iter().filter(|(_, n)| *n > 0).count();
    checklist.record_ok(
        "security checks",
        format!(
            "{} finding(s) · {} checks ran · {} tripped · {} clean",
            findings.len(),
            coverage.len(),
            tripped,
            coverage.len() - tripped
        ),
    );
    {
        let crit = findings
            .iter()
            .filter(|f| matches!(f.severity, adhammer_core::finding::Severity::Critical))
            .count();
        ui::ok(&format!(
            "{} finding(s) ({crit} critical) · {} control-path(s) to Tier-0",
            findings.len(),
            paths.len()
        ));
    }

    // The cheapest routes, hop by hop, with the command that walks each hop. A hop with no
    // executor is printed as such rather than silently skipped.
    for p in paths.iter().take(5) {
        eprintln!("\n[>] {} (cost {})", p.render(), p.cost);
        for (i, s) in p.steps.iter().enumerate() {
            match &s.command {
                Some(c) => eprintln!("    {}. {:<26} {}", i + 1, s.edge, c),
                None => eprintln!("    {}. {:<26} (detection only)", i + 1, s.edge),
            }
            eprintln!("       fix: {}", s.mitigation);
        }
    }

    // Optional BloodHound export (BloodHound CE ingest .zip; the built-in path emits
    // schema v5 which BH-CE 5.x and 6.x both accept — the opt-in `rusthound-ce` feature
    // writes v6 instead) alongside the report.
    // Two paths: the DEPRECATED --bloodhound flag (kept working through 1.4.x for one
    // release cycle) and the new --out=<path>.zip auto-inference. --bloodhound wins if
    // both are set so scripts that already know their zip path don't silently overwrite.
    if let Some(path) = &a.bloodhound {
        ui::warn(
            "`--bloodhound <path>` is DEPRECATED (slated for removal in 1.6). Use \
             `--out <path.zip>` instead — the .zip extension routes to the BloodHound-CE bundle \
             writer automatically.",
        );
        let p = std::path::Path::new(path);
        let n = adhammer_bloodhound::export_zip(&snap, p)?;
        ui::ok(&format!(
            "BloodHound export: {} JSON files → {}",
            n,
            p.display()
        ));
    } else if let Some(path) = &a.out {
        // --out routing: infer BloodHound bundle from a .zip extension. Non-.zip
        // extensions defer to the report-render path below (json / html).
        let ext = std::path::Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "zip" {
            let p = std::path::Path::new(path);
            let n = adhammer_bloodhound::export_zip(&snap, p)?;
            ui::ok(&format!(
                "BloodHound export: {} JSON files → {}",
                n,
                p.display()
            ));
        }
    }

    // ESC registry probe: ESC6/7/10/11/12/16 via MS-RRP over the DC's Remote Registry.
    // Runs automatically when a CA is discovered in the LDAP snapshot. Best-effort — if the
    // Remote Registry service is stopped the scan still completes with passive findings only.
    //
    // WS-SCAN-ONLY-FILTER: the ESC-registry probe emits findings tagged `A-Esc6-registry`
    // ..`A-Esc16-registry`. Skip the probe entirely when `--only` is set and doesn't include
    // any of those ids, so the 0-vuln assurance banner isn't blocked by an unrelated probe.
    // `--skip` naming any of the ids also disables the probe.
    let esc_probe_ids: [&str; 6] = [
        "A-Esc6-registry",
        "A-Esc7-registry",
        "A-Esc10-registry",
        "A-Esc11-registry",
        "A-Esc12-registry",
        "A-Esc16-registry",
    ];
    let esc_probe_wanted = if !a.only.is_empty() {
        a.only.iter().any(|s| esc_probe_ids.contains(&s.as_str()))
    } else {
        !a.skip.iter().any(|s| esc_probe_ids.contains(&s.as_str()))
    };
    if esc_probe_wanted {
        let ca_names: Vec<String> = snap
            .iter_class("pKIEnrollmentService")
            .filter_map(|o| o.one("cn").or_else(|| o.one("name")).map(|s| s.to_string()))
            .collect();
        if !ca_names.is_empty() {
            let host = a
                .auth
                .url
                .split("://")
                .nth(1)
                .unwrap_or(&a.auth.url)
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .to_string();
            let domain = snap.domain.netbios.clone().unwrap_or_else(|| {
                snap.domain
                    .domain_dn
                    .split(',')
                    .find_map(|p| {
                        p.trim()
                            .strip_prefix("DC=")
                            .or_else(|| p.trim().strip_prefix("dc="))
                    })
                    .unwrap_or("")
                    .to_uppercase()
            });
            let user = a
                .auth
                .user
                .split('@')
                .next()
                .and_then(|s| s.split('\\').next_back())
                .unwrap_or(&a.auth.user)
                .to_string();
            let sp = ui::Spinner::start("ESC registry probe (MS-RRP)");
            match esc_registry_probe(&host, &domain, &user, &a.auth.password, &ca_names).await {
                Ok(esc_findings) => {
                    let n = esc_findings.len();
                    findings.extend(esc_findings);
                    if n > 0 {
                        sp.done(&format!(
                            "{n} registry-based ESC finding(s) (ESC6/7/10/11/12/16)"
                        ));
                    } else {
                        sp.done("no registry-based ESC exposure");
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("0xc00000ac") || msg.contains("winreg") {
                        sp.done_warn(
                            "Remote Registry unavailable — ESC6/7/10/11/12/16 skipped (passive checks unaffected)",
                        );
                    } else {
                        sp.done_warn(&format!("ESC registry probe failed: {e:#}"));
                    }
                }
            }
        }
    }

    // ESC8 web-enrollment probe: check each CA host for HTTP NTLM relay exposure.
    {
        let ca_hosts: Vec<String> = snap
            .iter_class("pKIEnrollmentService")
            .filter_map(|o| o.one("dNSHostName").map(|s| s.to_string()))
            .filter(|h| !h.is_empty())
            .collect();
        for host in &ca_hosts {
            if let Some(probe) = esc8_probe(host).await {
                findings.push(adhammer_core::Finding {
                    id: "A-Esc8".into(),
                    title: format!(
                        "ESC8: web enrollment at http://{host}/certsrv exposes NTLM (relayable)"
                    ),
                    category: adhammer_core::finding::Category::Anomalies,
                    severity: adhammer_core::finding::Severity::Critical,
                    mitre: vec![adhammer_core::finding::mitre::CERT_ABUSE],
                    affected: vec![host.clone()],
                    evidence: vec![adhammer_core::Evidence::new(
                        format!("HTTP {host}/certsrv (ESC8 probe)"),
                        probe.finding_text.clone(),
                    )],
                    // WS-WPT session 4: the actual GET/response transcript that produced this finding.
                    exchange: probe.wire,
                    detail: format!(
                        "The CA at {host} exposes HTTP web enrollment with NTLM authentication \
                         over cleartext — a coerced machine's NTLM can be relayed for a cert, \
                         then PKINIT'd for that machine's TGT."
                    ),
                    impact: Some(
                        "Attacker coerces a DC (PetitPotam/PrinterBug), relays its NTLM to \
                         the web enrollment endpoint, obtains a machine cert, PKINITs for the \
                         DC's TGT, then DCSync. Full domain compromise from any authenticated user."
                            .into(),
                    ),
                    remediation:
                        "Disable HTTP web enrollment or require HTTPS + Extended Protection (EPA); \
                         enforce SMB/LDAP signing to blunt the relay."
                            .into(),
                    weight_bonus: 30,
                });
            }
        }
    }

    // Optional SYSVOL sweep: GPP cpasswords (MS14-025) + default-policy signing/NTLM.
    if let Some(sysvol) = &a.sysvol {
        let root = std::path::Path::new(sysvol);
        let hits = adhammer_sysvol::scan(root);
        tracing::info!(gpp = hits.len(), "sysvol GPP swept");
        // G-20: land recovered plaintext in a 0600 artifact only when the operator
        // explicitly asks. The finding itself never carries the secret.
        if let Some(out) = &a.gpp_dump_out {
            if hits.is_empty() {
                ui::warn("--gpp-dump-out: no GPP cpasswords recovered; nothing written");
            } else {
                let path = std::path::Path::new(out);
                adhammer_sysvol::write_dump(&hits, path)
                    .with_context(|| format!("writing GPP dump to {out}"))?;
                ui::artifact(&format!("GPP dump ({} secret(s), 0600)", hits.len()), out);
            }
        }
        if let Some(f) = adhammer_sysvol::finding(&hits) {
            findings.insert(0, f);
        }
        let policy = adhammer_sysvol::gptmpl::scan_policy(root);
        findings.extend(adhammer_sysvol::gptmpl::policy_findings(&policy));
    }

    // WS-BHG (1.4.6): pre-render the BloodHound-style principal graph from the same ControlGraph
    // we already built; Report just carries the SVG string (it never sees the graph itself).
    let bh_svg = adhammer_report::graph_bh::to_svg(&graph);

    let mut report = Report::build(
        &snap.domain.domain_dn,
        findings,
        paths,
        stats,
        &RiskConfig::default(),
    )
    .with_coverage(coverage)
    .with_bh_svg(bh_svg);

    // WS-19: baseline diff. Read a prior scan's JSON and tag NEW / RESOLVED / SEVERITY-CHANGED.
    // Best-effort: a missing/unparsable baseline warns to stderr and the scan still emits.
    if let Some(path) = &a.baseline {
        match std::fs::read_to_string(path) {
            Ok(prior) => {
                match adhammer_report::BaselineDiff::compute(&prior, &report.findings, path) {
                    Ok(diff) => {
                        ui::ok(&format!(
                        "baseline diff vs {path}: +{} new / -{} resolved / ~{} severity-changed",
                        diff.summary.new, diff.summary.resolved, diff.summary.severity_changed
                    ));
                        report.baseline_diff = Some(diff);
                    }
                    Err(e) => ui::warn(&format!("baseline diff skipped: {e}")),
                }
            }
            Err(e) => ui::warn(&format!("baseline read failed ({path}): {e}")),
        }
    }

    // WS-9 (1.4.1): --out-all writes all four report formats into a directory,
    // in one pass. Preserves --out (single-file) semantics; the two flags are
    // mutually exclusive at runtime — --out-all wins if both are given.
    // WS-OUT-ALL-STAGES (1.4.7): update the checklist BEFORE returning so the
    // end-of-run card doesn't misread as "NOT ATTEMPTED" even though both
    // composite-chain build and report emit did complete. The single-format
    // --out path below records the same two stages after writing.
    if let Some(dir) = &a.out_all {
        checklist.record_ok(
            "composite chains + baseline diff",
            "computed as part of Report::build",
        );
        let n = write_out_all(&report, dir, a.top_n)?;
        checklist.record_ok("write report", format!("all-formats · {n} bytes"));
        return Ok(());
    }

    // Resolve output format + destination.
    //
    // Order of precedence:
    //   1. --format explicit                              → wins over any inference
    //   2. --out=<path>.{json,html,md,txt,zip} inference  → picks format from extension
    //   3. default --format json                          → stdout
    //
    // .zip via --out is already handled above (BloodHound-CE bundle). Here we route
    // the JSON / HTML / Markdown / plaintext report bodies.
    let explicit_format = std::env::args().any(|a| a == "--format");
    let format = if explicit_format {
        a.format.clone()
    } else if let Some(path) = &a.out {
        match std::path::Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("html") => "html".to_string(),
            Some("md") | Some("markdown") => "md".to_string(),
            Some("txt") | Some("text") => "txt".to_string(),
            Some("xlsx") => "xlsx".to_string(),
            Some("ndjson") | Some("jsonl") => "ndjson".to_string(),
            Some("zip") => {
                // .zip already written; nothing to serialise here.
                return Ok(());
            }
            _ => "json".to_string(),
        }
    } else {
        a.format.clone()
    };

    // 1.6.1 T6: XLSX is binary — split out BEFORE building a String body.
    // Stdout isn't a useful target for a 10+ KB binary blob, so --format xlsx
    // without --out errors loudly rather than dumping OOXML into the terminal.
    if format == "xlsx" {
        let bytes = report.to_xlsx().context("serialize XLSX report")?;
        match &a.out {
            Some(path) if path != "-" => {
                std::fs::write(path, &bytes)
                    .with_context(|| format!("write scan report → {path}"))?;
                ui::ok(&format!(
                    "xlsx report written → {} ({} bytes)",
                    path,
                    bytes.len()
                ));
            }
            _ => {
                anyhow::bail!(
                    "--format xlsx requires --out <path.xlsx> — refusing to dump a binary \
                     workbook to stdout"
                );
            }
        }
        checklist.record_ok(
            "composite chains + baseline diff",
            "computed as part of Report::build",
        );
        checklist.record_ok("write report", format!("xlsx · {} bytes", bytes.len()));
        return Ok(());
    }

    let body = match format.as_str() {
        "html" => report.to_html(),
        "md" => report.to_markdown(),
        "txt" => report.to_text_summary(a.top_n),
        "ndjson" => report.to_ndjson(),
        _ => report.to_json(),
    };

    match &a.out {
        Some(path) if path != "-" => {
            std::fs::write(path, &body).with_context(|| format!("write scan report → {path}"))?;
            ui::ok(&format!(
                "{} report written → {} ({} bytes)",
                format,
                path,
                body.len()
            ));
        }
        _ => {
            println!("{body}");
        }
    }
    checklist.record_ok(
        "composite chains + baseline diff",
        "computed as part of Report::build",
    );
    checklist.record_ok("write report", format!("{format} · {} bytes", body.len()));
    Ok(())
}

/// WS-9: dump all four formats into `dir`. Filenames match AyDee's convention:
/// `report.{json,md,html}` + `report-summary.txt`.
///
/// Returns the total bytes written across the four formats so the caller can
/// record it in the StageChecklist (WS-OUT-ALL-STAGES, 1.4.7).
fn write_out_all(report: &Report, dir: &str, top_n: usize) -> Result<usize> {
    let d = std::path::Path::new(dir);
    std::fs::create_dir_all(d).with_context(|| format!("create --out-all dir {dir}"))?;
    let quads = [
        ("report.json", report.to_json()),
        ("report.md", report.to_markdown()),
        ("report.html", report.to_html()),
        ("report-summary.txt", report.to_text_summary(top_n)),
    ];
    let mut total = 0usize;
    for (name, body) in &quads {
        let path = d.join(name);
        std::fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
        ui::ok(&format!(
            "{} written ({} bytes)",
            path.display(),
            body.len()
        ));
        total += body.len();
    }
    Ok(total)
}

/// WS-11: `--anonymous` — port scan + RootDSE + null-session SMB + SRV lookup.
/// Emits a smaller anonymous-mode report through the same JSON/HTML/MD/TXT
/// renderers, so the output-format flags (`--out`, `--out-all`, `--format`)
/// behave identically to the authenticated path.
async fn scan_anonymous(a: ScanArgs) -> Result<()> {
    let sp = ui::Spinner::start("anonymous fingerprint (port scan + RootDSE + SMB + SRV)");
    let anon = crate::attacks::scan_anonymous::run(&a.auth.url, a.auth.insecure).await?;
    sp.done(&format!(
        "{} anonymous finding(s) from external fingerprint",
        anon.findings.len()
    ));

    let domain_label = if anon.domain.is_empty() {
        format!("{} (anonymous)", anon.host)
    } else {
        format!("{} (anonymous — domain {})", anon.host, anon.domain)
    };

    let report = Report::build(
        &domain_label,
        anon.findings,
        Vec::new(),
        (0, 0),
        &RiskConfig::default(),
    );

    if let Some(dir) = &a.out_all {
        write_out_all(&report, dir, a.top_n)?;
        return Ok(());
    }

    let explicit_format = std::env::args().any(|a| a == "--format");
    let format = if explicit_format {
        a.format.clone()
    } else if let Some(path) = &a.out {
        match std::path::Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("html") => "html".to_string(),
            Some("md") | Some("markdown") => "md".to_string(),
            Some("txt") | Some("text") => "txt".to_string(),
            _ => "json".to_string(),
        }
    } else {
        a.format.clone()
    };

    let body = match format.as_str() {
        "html" => report.to_html(),
        "md" => report.to_markdown(),
        "txt" => report.to_text_summary(a.top_n),
        "ndjson" => report.to_ndjson(),
        _ => report.to_json(),
    };

    match &a.out {
        Some(path) if path != "-" => {
            std::fs::write(path, &body)
                .with_context(|| format!("write anonymous report → {path}"))?;
            ui::ok(&format!(
                "anonymous {} report written → {} ({} bytes)",
                format,
                path,
                body.len()
            ));
        }
        _ => {
            println!("{body}");
        }
    }
    Ok(())
}
