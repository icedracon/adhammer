use crate::{
    cap_line as shorten, cat_key, cat_label, current_utc_date, evidence_status, fix_words,
    html_escape as e, sev_name, CheckCoverage, EvidenceStatus, Finding, Report, Severity,
    SEV_ORDER,
};
use std::collections::BTreeMap;
use std::fmt::Write;

mod about;
mod drawing;
mod principal;

const PRINT: &str = r#"<svg width="18" height="18" aria-hidden="true" viewBox="0 0 20 20"><path fill="none" stroke="currentColor" stroke-width="1.6" d="M5 7V2h10v5M5 14H2V7h16v7h-3M5 11h10v7H5zM14 9h2"/></svg>"#;
const GROUPS: &[(&str, &str)] = &[
    ("P", "Privileged accounts"),
    ("A", "Anomalies"),
    ("S", "Stale objects"),
    ("T", "Trusts"),
];

pub(super) fn render(report: &Report, types: &drawing::Types) -> String {
    let mut findings: Vec<_> = report.findings.iter().collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut out = head(&report.domain);
    out.push_str(&brand(&report.domain));
    out.push_str(r#"<main class="wrap"><section id="overview">"#);
    out.push_str(&counts(report));
    out.push_str(&drawing::map_section(report, &findings, types));
    out.push_str(&about::present_chains(report));
    out.push_str("</section>");
    out.push_str(&fixes(report, &findings));
    out.push_str(&wall(&report.coverage, &findings));
    out.push_str(&about::audit(report));
    out.push_str("</main></body></html>");
    out
}

// Encode only the bundled, immutable assets. Keep the workspace lockfile unchanged.
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut bytes = [0; 4];
        bytes[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(bytes);
        for i in 0..4 {
            let index = (bits >> (18 - 6 * i)) & 63;
            out.push(if i <= chunk.len() {
                ALPHABET[index as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn copyright(license: &'static [u8]) -> &'static str {
    std::str::from_utf8(license)
        .unwrap()
        .lines()
        .next()
        .unwrap()
}

fn head(domain: &str) -> String {
    use sha2::{Digest, Sha256};
    // HTML normalizes CRLF before checking the script against the CSP.
    let script = include_str!("../templates/report.js").replace("\r\n", "\n");
    let digest = base64(&Sha256::digest(script.as_bytes()));
    format!(
        r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'">
<title>ADhammer · {} · Active Directory audit</title>
<script>{script}</script>
<style>/* Inter and Big Shoulders · SIL Open Font License 1.1
{}
{}
*/
@font-face{{font-family:Inter;src:url(data:font/woff2;base64,{});font-weight:100 900;font-display:swap}}
@font-face{{font-family:Shoulders;src:url(data:font/woff2;base64,{});font-weight:100 900;font-display:swap}}
{}</style></head><body><a class="skip" href="#fixes">Skip to fixes</a>"##,
        e(domain),
        copyright(include_bytes!("../assets/Inter-LICENSE.txt")),
        copyright(include_bytes!("../assets/BigShoulders-OFL.txt")),
        base64(include_bytes!("../assets/inter.woff2")),
        base64(include_bytes!("../assets/bigshoulders.woff2")),
        include_str!("../templates/report.css")
    )
}

fn brand(domain: &str) -> String {
    let domain = if domain.is_empty() {
        "Domain not recorded"
    } else {
        domain
    };
    format!(
        r##"<header><div class="wrap mast">
    <div class="brand"><img width="40" height="40" src="data:image/webp;base64,{}" alt="">ADhammer</div>
    <div class="identity"><b>{}</b><time>{} UTC</time></div>
    <nav aria-label="Report"><a href="#fixes">Fixes</a><a href="#checks">Checks</a><a href="#about">About</a></nav>
    <div class="actions js"><button type="button" data-theme-toggle aria-label="Dark theme"><svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 2a8 8 0 0 1 0 16z" fill="currentColor"/></svg></button>
    <button class="print" type="button">{PRINT}Print</button></div></div></header>"##,
        base64(include_bytes!("../assets/logo.webp")),
        e(domain),
        current_utc_date()
    )
}

fn digits(n: usize) -> String {
    let mut s = n.to_string();
    let length = s.len();
    for offset in (3..length).step_by(3) {
        s.insert(length - offset, ',');
    }
    s
}

fn number(n: usize, unit: &str) -> String {
    format!("{} {unit}{}", digits(n), if n == 1 { "" } else { "s" })
}

fn rank(level: Severity) -> usize {
    SEV_ORDER.iter().position(|&s| s == level).unwrap()
}

fn badge(level: Severity, label: &str) -> String {
    format!(
        r#"<span class="severity s{}"><i aria-hidden="true"></i>{}</span>"#,
        rank(level),
        e(label)
    )
}

fn counts(report: &Report) -> String {
    let scope = if report.coverage.is_empty() {
        "no checks recorded".into()
    } else {
        number(report.coverage.len(), "check")
    };
    let mut out = format!(
        r#"<div class="counts"><b>{} · {scope}</b>"#,
        number(report.findings.len(), "finding")
    );
    for &level in SEV_ORDER {
        let n = report
            .findings
            .iter()
            .filter(|f| f.severity == level)
            .count();
        if n > 0 {
            out.push_str(&badge(
                level,
                &format!("{n} {}", sev_name(level).to_lowercase()),
            ));
        }
    }
    if let Some(d) = &report.baseline_diff {
        let s = &d.summary;
        write!(
            out,
            r##"<a href="#comparison">{} new, {} resolved, {} severity changed</a>"##,
            s.new, s.resolved, s.severity_changed
        )
        .unwrap();
    }
    out.push_str("</div>");
    out
}

fn fix_title(f: &Finding) -> &str {
    fix_words::title(&f.id).unwrap_or(&f.title)
}

fn no_map(report: &Report, findings: &[&Finding]) -> String {
    if report.coverage.is_empty() {
        return r#"<h1>No checks were recorded.</h1><p class="lead">This result cannot be judged. Check what the audit collected before relying on it.</p>"#.into();
    }
    if let Some(f) = findings.first() {
        return format!(
            r##"<h1>{}</h1><p class="lead">No access paths are listed. Start with this {} finding. <a href="#fix-1">Open the fix</a></p>"##,
            e(fix_title(f)),
            sev_name(f.severity).to_lowercase()
        );
    }
    let mut text = format!(
        "The audit recorded {} and {}.",
        number(report.coverage.len(), "check"),
        number(report.graph_nodes, "object")
    );
    let scope = GROUPS
        .iter()
        .filter(|(key, _)| report.coverage.iter().any(|c| group(c) == *key))
        .map(|(_, name)| name.to_lowercase())
        .collect::<Vec<_>>()
        .join(", ");
    if !scope.is_empty() {
        write!(text, " Checks covered {scope}.").unwrap();
    }
    format!(
        r##"<h1>No findings were reported.</h1><p class="lead">{text} This is not an all-clear. <a href="#checks">See what was checked</a></p>"##
    )
}

fn fold(title: &str, body: &str, anchor: &str) -> String {
    let id = if anchor.is_empty() {
        String::new()
    } else {
        format!(r#" id="{}""#, e(anchor))
    };
    format!(
        r#"<details class="fold"{id}><summary>{}</summary><div>{body}</div></details>"#,
        e(title)
    )
}

fn listed(items: impl ExactSizeIterator<Item = String>, noun: &str) -> String {
    let count = items.len();
    let mut out = String::from(r#"<ul class="items">"#);
    for (i, item) in items.enumerate() {
        if i == 8 {
            write!(out,r#"</ul><details class="fold"><summary>Show all {} {noun}</summary><div><ul class="items">"#,digits(count)).unwrap();
        }
        write!(out, "<li>{item}</li>").unwrap();
    }
    out.push_str("</ul>");
    if count > 8 {
        out.push_str("</div></details>");
    }
    out
}

fn object_label(values: &[String]) -> String {
    let [value] = values else {
        return if values.is_empty() {
            "None listed".into()
        } else if values.iter().all(|v| v.contains(" → ")) {
            number(values.len(), "path")
        } else {
            number(values.len(), "object")
        };
    };
    let mut label = value.as_str();
    let path;
    if let Some(dn) = label.strip_prefix("CN=") {
        label = dn.split(',').next().unwrap();
    } else if label.contains(" → [") {
        let first = label.split(" → ").next().unwrap();
        let last = label
            .rsplit(" → ")
            .next()
            .unwrap()
            .split(" (cost ")
            .next()
            .unwrap();
        path = format!("{first} → {last}");
        label = &path;
    }
    if let Some((name, n)) = label
        .strip_suffix(" members)")
        .and_then(|s| s.rsplit_once(" ("))
    {
        if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
            label = name;
        }
    }
    if label == "1 user objects" {
        label = "1 user object";
    }
    shorten(label, 38)
}

// A stop must be followed by whitespace or the end. Dots inside OIDs and version numbers stay put.
pub(super) fn sentences(mut text: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        text = text.trim_start();
        if text.is_empty() {
            return None;
        }
        let end = text
            .match_indices(['.', '?', '!'])
            .find_map(|(i, _)| {
                let rest = text[i + 1..].trim_start_matches(['"', '\'', '”', '’']);
                (rest.is_empty() || rest.starts_with(char::is_whitespace))
                    .then_some(text.len() - rest.len())
            })
            .unwrap_or(text.len());
        let (sentence, rest) = text.split_at(end);
        text = rest;
        Some(sentence)
    })
}

fn steps(text: &str) -> String {
    let mut out = String::new();
    let mut opened = false;
    for part in sentences(if text.trim().is_empty() {
        "No steps recorded."
    } else {
        text
    }) {
        if fix_words::NOTES.contains(&part) {
            write!(out, r#"<p class="note">{}</p>"#, e(part)).unwrap();
        } else {
            out.push_str(if opened { "</li><li>" } else { "<ol><li>" });
            out.push_str(&e(part));
            opened = true;
        }
    }
    if opened {
        out.push_str("</li></ol>");
    }
    out
}

fn next(command: &str, acts: bool) -> String {
    let note = if acts {
        "This command acts on the domain and can change it. Run it only with permission."
    } else {
        "Run it only with permission for this domain."
    };
    format!(
        r#"<details class="next"><summary>Next</summary><code>{}</code><p>{note}</p></details>"#,
        e(command)
    )
}

fn exchange(f: &Finding) -> String {
    if f.exchange.is_empty() {
        return String::new();
    }
    let mut out = format!(
        r#"<details class="wire"><summary>Wire exchange · {}</summary>"#,
        number(f.exchange.len(), "frame")
    );
    for frame in &f.exchange {
        let direction = match frame.direction {
            adhammer_core::WireDirection::Sent => "Sent →",
            adhammer_core::WireDirection::Recv => "Received ←",
        };
        write!(out, "<p><b>{direction}</b> · {:?}", frame.layer).unwrap();
        if let Some(n) = frame.opnum {
            write!(out, " · opnum={n}").unwrap();
        }
        write!(out, "</p><code>{}</code>", e(&frame.summary)).unwrap();
        if let Some(hex) = &frame.raw_hex {
            write!(out, "<code>{}</code>", e(hex)).unwrap();
        }
    }
    out.push_str("</details>");
    out
}

fn proof(f: &Finding) -> String {
    let evidence = if f.evidence.is_empty() {
        "<p>No evidence recorded.</p>".into()
    } else {
        listed(
            f.evidence
                .iter()
                .map(|v| format!("<code>{}</code><code>{}</code>", e(&v.source), e(&v.value))),
            "records",
        )
    };
    let affected = if f.affected.is_empty() {
        "<p>No objects listed.</p>".into()
    } else {
        listed(f.affected.iter().map(|s| e(s)), "objects")
    };
    format!(
        r#"<div class="proof"><h4>What was seen</h4><p><b>{}</b></p>
    <p>{}</p>{evidence}{}
    <h4>Affected objects</h4><div class="objects">{affected}</div></div>"#,
        e(&f.title),
        e(&f.detail),
        exchange(f)
    )
}

fn finding_row(i: usize, f: &Finding, check: Option<&CheckCoverage>, tag: &str) -> String {
    let title = e(fix_title(f));
    let status = evidence_status(f);
    let state = status.label();
    let level = sev_name(f.severity);
    let mitre = if f.mitre.is_empty() {
        "None listed".into()
    } else {
        f.mitre
            .iter()
            .map(|m| format!("{} {}", m.id, m.name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut index = format!(
        "{} {} {}",
        cat_key(f.category),
        f.remediation,
        status.as_str()
    );
    let mut meta = format!("<span>{tag}{}</span>", cat_label(f.category));
    if f.weight_bonus != 0 {
        write!(meta, "<span>Weight bonus {}</span>", f.weight_bonus).unwrap();
    }
    if let Some(c) = check {
        write!(
            index,
            " {} {} {} {}",
            c.title,
            c.control_areas.join(" "),
            c.mitre.join(" "),
            c.kill_chain_phase
        )
        .unwrap();
        write!(meta, "<span>{}</span>", e(&check_info(c))).unwrap();
    }
    let command = f
        .next_command()
        .map(|nc| next(&nc.command, nc.requires_consent))
        .unwrap_or_default();
    format!(
        r##"<article class="job" data-level="{level}" data-state="{state}" data-index="{}">
    <label class="tick"><input type="checkbox" aria-label="Done · {title}"></label>
    <details><summary><span class="jobtitle">{title}</span>{}
    <span class="who">{}</span><span class="state state-{}">{state}</span></summary>
    <div class="inside" id="fix-{i}"><div><h4>Steps</h4>{}
    <div class="why"><h4>Why it matters</h4><p>{}</p></div>{command}</div>
    {}</div><div class="meta"><code>{}</code><span>MITRE · {}</span>{meta}
    <a href="#fix-{i}">Link to this fix</a></div></details></article>"##,
        e(&index),
        badge(f.severity, level),
        e(&object_label(&f.affected)),
        status.as_str(),
        steps(&f.remediation),
        e(f.impact.as_deref().unwrap_or_default()),
        proof(f),
        e(&f.id),
        e(&mitre)
    )
}

fn select(id: &str, label: &str, values: impl Iterator<Item = &'static str>) -> String {
    let mut out =
        format!(r#"<select id="{id}" aria-label="{label}"><option value="">{label}</option>"#);
    for value in values {
        write!(out, "<option>{value}</option>").unwrap();
    }
    out.push_str("</select>");
    out
}

fn filters(findings: &[&Finding]) -> String {
    let levels = SEV_ORDER
        .iter()
        .filter(|&&s| findings.iter().any(|f| f.severity == s))
        .map(|&s| sev_name(s));
    let mut states = Vec::new();
    for f in findings {
        let state = evidence_status(f);
        if !states.contains(&state) {
            states.push(state);
        }
    }
    let mut legend = String::new();
    for state in EvidenceStatus::ALL {
        let n = findings
            .iter()
            .filter(|f| evidence_status(f) == state)
            .count();
        write!(
            legend,
            "<p><b>{}</b> ({n}) · {}</p>",
            state.label(),
            state.meaning()
        )
        .unwrap();
    }
    format!(
        r#"<div class="controls js">
    <label class="search"><svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20"><g stroke="currentColor" stroke-width="1.6" fill="none"><circle cx="8" cy="8" r="5.5"/><path d="M12 12l6 6"/></g></svg>
    <input id="query" type="search" aria-label="Search fixes" placeholder="Search fixes, objects or IDs"></label>
    {}{}
    <label class="pending"><input type="checkbox" id="unfinished">Unfinished only</label></div>
    <div class="tools"><details class="legend"><summary>What the evidence labels mean</summary>{legend}</details>
    <output id="shown" class="js"></output><button id="reset" class="link js" hidden>Clear filters</button></div>"#,
        select("level", "All severities", levels),
        select(
            "status",
            "All evidence",
            states.into_iter().map(EvidenceStatus::label)
        )
    )
}

fn tick_key(report: &Report) -> String {
    let mut hash = 0_i32;
    let mut len = 0;
    for unit in serde_json::to_string(report).unwrap().encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(unit));
        len += 1;
    }
    format!("adhammer:{hash}:{len}")
}

fn fixes(report: &Report, findings: &[&Finding]) -> String {
    if findings.is_empty() {
        let msg = if report.coverage.is_empty() {
            "There are no recorded checks to base fixes on."
        } else {
            "No fixes are listed."
        };
        return format!(r#"<section id="fixes"><h2>Fixes</h2><p>{msg}</p></section>"#);
    }
    let mut out = format!(
        r#"<section id="fixes"><div class="sectionhead"><h2>Fixes</h2>
    <output class="js" id="done">0 of {} done</output>
    <span class="muted js" id="storage">Ticks stay in this browser.</span>
    <button class="js print" id="work">{PRINT}Print work order</button></div>
    {}<div class="jobs" data-storage-key="{}">"#,
        findings.len(),
        filters(findings),
        tick_key(report)
    );
    let checks: BTreeMap<_, _> = report.coverage.iter().map(|c| (c.id.as_str(), c)).collect();
    for (i, f) in findings.iter().enumerate() {
        out.push_str(&finding_row(
            i + 1,
            f,
            checks
                .get(f.id.as_str())
                .or_else(|| checks.get(owner(&f.id)))
                .copied(),
            report.baseline_tag(&f.id),
        ));
    }
    out.push_str("</div></section>");
    out
}

fn group(check: &CheckCoverage) -> &str {
    check.id.split('-').next().unwrap()
}

// Some checks report under more specific ids. Their gate must open for those findings too.
fn owner(id: &str) -> &str {
    match id.strip_suffix("-ms-crtd").unwrap_or(id) {
        "A-CaExpiry" | "A-CaWeakSig" | "A-NtAuthForeign" | "A-Esc8" => "A-AdcsCa",
        id if id.starts_with("A-Esc") => "A-AdcsEsc",
        id if id.starts_with("P-Exchange") => "P-Exchange",
        id if id.starts_with("P-Sccm") => "P-Sccm",
        id if id.starts_with("P-SidHistory") => "P-SidHistory",
        id => id,
    }
}

fn check_result(c: &CheckCoverage) -> String {
    if c.findings == 0 {
        "Found nothing".into()
    } else {
        format!(
            "{} recorded · No matching fix",
            number(c.findings, "finding")
        )
    }
}

fn check_info(c: &CheckCoverage) -> String {
    [
        c.control_areas.join(", "),
        c.mitre.join(", "),
        c.kill_chain_phase.clone(),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(" · ")
}

fn inspection(i: usize, c: &CheckCoverage) -> String {
    let info = [check_result(c), c.id.clone(), check_info(c)]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let info = e(&info);
    let mut out = format!(
        r#"<div class="inspection" id="check-{i}" tabindex="-1"><h3>What this check looks for</h3>
    <p>{}</p><p class="muted">{info}</p>"#,
        e(&c.title)
    );
    for (heading, value) in [
        ("What it would mean", &c.hypothetical_impact),
        ("Remediation", &c.remediation),
    ] {
        if !value.is_empty() {
            write!(out, "<h4>{heading}</h4><p>{}</p>", e(value)).unwrap();
        }
    }
    out.push_str(r##"<a href="#checks">Back to checks ↑</a></div>"##);
    out
}

fn gate(i: usize, c: &CheckCoverage, hit: Option<(usize, Severity)>) -> String {
    let (href, state, status, mark) = if let Some((idx, level)) = hit {
        let rank = rank(level);
        (
            format!("fix-{idx}"),
            format!("open s{rank}"),
            format!("{} · Open fix", sev_name(level)),
            format!(r#"<span class="severity s{rank}"><i></i></span>"#),
        )
    } else {
        (
            format!("check-{i}"),
            "closed".into(),
            check_result(c),
            r#"<b class="bar"></b>"#.into(),
        )
    };
    let title = e(if c.title.is_empty() { &c.id } else { &c.title });
    format!(
        r##"<a class="gate {state}" href="#{href}" aria-label="{title} · {status}"
    data-check="{}" data-findings="{}">
    <i aria-hidden="true">{mark}</i><span class="tip">{title} · {status}</span></a>"##,
        e(&c.id),
        c.findings
    )
}

fn wall(coverage: &[CheckCoverage], findings: &[&Finding]) -> String {
    if coverage.is_empty() {
        return r#"<section id="checks"><h2>Checks</h2><p>No check results were recorded. <b>Inconclusive.</b></p></section>"#.into();
    }
    let mut matches = BTreeMap::new();
    let mut owned = BTreeMap::new();
    for (i, f) in findings.iter().enumerate() {
        matches.entry(f.id.as_str()).or_insert((i + 1, f.severity));
        owned.entry(owner(&f.id)).or_insert((i + 1, f.severity));
    }
    let mut groups: Vec<(&str, Vec<String>, usize)> = Vec::new();
    let mut panels = String::new();
    let mut total = 0;
    for (i, c) in coverage.iter().enumerate() {
        let key = group(c);
        let hit = matches
            .get(c.id.as_str())
            .or_else(|| owned.get(c.id.as_str()).filter(|_| c.findings > 0))
            .copied();
        let idx = groups.iter().position(|g| g.0 == key).unwrap_or_else(|| {
            groups.push((key, Vec::new(), 0));
            groups.len() - 1
        });
        let (_, gates, n) = &mut groups[idx];
        gates.push(gate(i + 1, c, hit));
        if hit.is_some() {
            *n += 1;
            total += 1;
        } else {
            panels.push_str(&inspection(i + 1, c));
        }
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.1.len()));
    let mut out = format!(
        r#"<section id="checks"><div class="sectionhead"><h2>Checks</h2><b>{total} open · {} closed</b></div><p>"#,
        coverage.len() - total
    );
    if total > 0 {
        out.push_str("Open gates lead to fixes. ");
    }
    if total < coverage.len() {
        out.push_str("Select a closed gate to see what it checks. ");
    }
    out.push_str("“Found nothing” is not an all-clear.</p>");
    let partial = coverage
        .iter()
        .filter(|c| {
            c.findings == 0
                && (c.remediation.contains("Remote Registry")
                    || c.title.contains("not present")
                    || c.title.contains("not installed"))
        })
        .count();
    if partial > 0 {
        write!(
            out,
            r#"<p class="muted">{} could not fully exercise their target.</p>"#,
            number(partial, "check")
        )
        .unwrap();
    }
    out.push_str(r#"<div class="wall">"#);
    for (key, gates, n) in groups {
        let label = GROUPS.iter().find(|g| g.0 == key).map_or(key, |g| g.1);
        write!(
            out,
            r#"<div class="bank"><div><h3>{}</h3>
        <span class="muted">{n} of {} open</span></div>
        <div class="gates">{}</div></div>"#,
            e(label),
            gates.len(),
            gates.concat()
        )
        .unwrap();
    }
    out.push_str("</div>");
    out.push_str(&panels);
    out.push_str("</section>");
    out
}
