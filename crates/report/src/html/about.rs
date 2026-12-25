use super::{e, fold, next, number, principal};
use crate::{AttackPath, BaselineDiff, CompositeChain, Report};
use std::fmt::Write;

pub(super) fn table<const N: usize, S: AsRef<str>>(
    headings: [&str; N],
    rows: impl IntoIterator<Item = [S; N]>,
) -> String {
    let mut out = String::from("<table><thead><tr>");
    for h in headings {
        write!(out, r#"<th scope="col">{h}</th>"#).unwrap();
    }
    out.push_str("</tr></thead><tbody>");
    for row in rows {
        out.push_str("<tr>");
        for (h, v) in headings.into_iter().zip(row) {
            write!(out, r#"<td data-label="{h}">{}</td>"#, e(v.as_ref())).unwrap();
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    out
}

fn principal_name(name: &str, sid: &str) -> String {
    let attr = if sid.is_empty() {
        String::new()
    } else {
        format!(r#" title="{}""#, e(sid))
    };
    format!("<bdi{attr}>{}</bdi>", e(name))
}

fn path_list(paths: &[AttackPath]) -> String {
    if paths.is_empty() {
        return "<p>No access paths are listed.</p>".into();
    }
    let mut refs = Vec::new();
    let mut body = String::from(r#"<ol class="paths">"#);
    for p in paths {
        let (mut name, mut sid) = (&p.principal, &p.principal_sid);
        write!(body, "<li>{}", principal_name(name, sid)).unwrap();
        for step in &p.steps {
            if &step.from != name || (!step.from_sid.is_empty() && &step.from_sid != sid) {
                write!(body, " · {}", principal_name(&step.from, &step.from_sid)).unwrap();
            }
            let link = [step.edge, step.impact, step.mitigation];
            let n = refs.iter().position(|r| r == &link).unwrap_or_else(|| {
                refs.push(link);
                refs.len() - 1
            }) + 1;
            (name, sid) = (&step.to, &step.to_sid);
            write!(
                body,
                r#" <span data-link="{n}">→ {} →</span> {}"#,
                e(step.edge),
                principal_name(name, sid)
            )
            .unwrap();
        }
        if p.steps.is_empty() || name != &p.target {
            write!(body, " → {}", e(&p.target)).unwrap();
        }
        write!(body, " <span>· cost {}</span>", p.cost).unwrap();
        for (i, step) in p.steps.iter().enumerate() {
            if let Some(command) = &step.command {
                write!(
                    body,
                    r#"<div class="hop">{}. {} · {} → {}{}</div>"#,
                    i + 1,
                    e(step.edge),
                    e(&step.from),
                    e(&step.to),
                    next(command, true)
                )
                .unwrap();
            }
        }
        body.push_str("</li>");
    }
    body.push_str("</ol>");
    if !refs.is_empty() {
        body.push_str(&table(["Link", "Impact", "Mitigation"], refs));
    }
    fold(&format!("Listed paths · {}", paths.len()), &body, "paths")
}

pub(super) fn present_chains(report: &Report) -> String {
    let mut out = String::new();
    for chain in report.composite_chains.iter().filter(|c| c.present) {
        if out.is_empty() {
            out.push_str(r#"<aside class="chains"><h3>Attack chains</h3>"#);
        }
        write!(
            out,
            r#"<h4>{}</h4><p>{}</p><p class="muted">Requires <code>{}</code></p>"#,
            e(chain.title),
            e(chain.impact),
            e(&chain.requires.join(", "))
        )
        .unwrap();
    }
    if !out.is_empty() {
        out.push_str("</aside>");
    }
    out
}

fn chains(records: &[CompositeChain]) -> String {
    if records.is_empty() {
        return "<p>No composite chains marked present.</p>".into();
    }
    let mut body = String::new();
    for c in records {
        let state = if c.present { "Present" } else { "Not present" };
        write!(
            body,
            r#"<h4 data-present="{}">{} · {state}</h4><p>{}</p><code>{}</code>"#,
            c.present,
            e(c.title),
            e(c.impact),
            e(&c.requires.join(", "))
        )
        .unwrap();
    }
    let count = records.iter().filter(|c| c.present).count();
    fold(&format!("Composite chains · {count} present"), &body, "")
}

fn comparison(d: &BaselineDiff) -> String {
    let s = &d.summary;
    let title = format!(
        "Earlier audit · {} new · {} resolved · {} severity changed · {} unchanged",
        s.new, s.resolved, s.severity_changed, s.unchanged
    );
    let mut body = format!("<p>Compared with {}</p>", e(&d.baseline));
    for (name, entries) in [("New", &d.new), ("Resolved", &d.resolved)] {
        if !entries.is_empty() {
            write!(body, "<h4>{name}</h4>").unwrap();
            body.push_str(&table(
                ["Check ID", "Object", "Severity"],
                entries.iter().map(|v| [&v.id, &v.object, &v.severity]),
            ));
        }
    }
    if !d.severity_changed.is_empty() {
        body.push_str("<h4>Severity changed</h4>");
        body.push_str(&table(
            ["Check ID", "Object", "From", "To"],
            d.severity_changed
                .iter()
                .map(|v| [&v.id, &v.object, &v.from, &v.to]),
        ));
    }
    fold(&title, &body, "comparison")
}

fn coverage(report: &Report) -> String {
    let areas = report.coverage_by_area();
    let phases = report.coverage_by_phase();
    if areas.is_empty() && phases.is_empty() {
        return String::new();
    }
    let mut body = format!(
        "<p>{} with no findings. Counts are per check.</p>",
        number(
            areas.iter().filter(|(_, n, _)| *n == 0).count(),
            "control area"
        )
    );
    let label = format!(
        "{} · {}",
        number(areas.len(), "control area"),
        number(phases.len(), "kill-chain phase")
    );
    for (title, rows) in [("Control area", areas), ("Kill-chain phase", phases)] {
        if !rows.is_empty() {
            body.push_str(&table(
                [title, "Tripped", "Found nothing"],
                rows.into_iter()
                    .map(|(name, t, c)| [name, t.to_string(), c.to_string()]),
            ));
        }
    }
    fold(&label, &body, "coverage")
}

pub(super) fn audit(report: &Report) -> String {
    let mut out = format!(
        r#"<section id="about"><h2>About this audit</h2>
    <p>{} · {}</p>"#,
        number(report.graph_nodes, "object"),
        number(report.graph_edges, "link")
    );
    out.push_str(&path_list(&report.top_paths));
    out.push_str(&chains(&report.composite_chains));
    if let Some(d) = &report.baseline_diff {
        out.push_str(&comparison(d));
    }
    out.push_str(&principal::graph(&report.bh_svg));
    out.push_str(&coverage(report));
    write!(
        out,
        r#"<p class="muted">adhammer {} · Report schema {}</p><p class="muted">Risk score {}"#,
        e(&adhammer_core::build::long_version()),
        report.schema_version,
        report.total_score
    )
    .unwrap();
    for (name, value) in &report.category_scores {
        write!(out, " · {} {value}", e(name)).unwrap();
    }
    write!(out,r#"</p><h3>Report fingerprint</h3><p class="muted">This sha256 fingerprint identifies the exact JSON report and changes when its contents change.</p><code class="fingerprint">{}</code></section>"#,report.content_hash()).unwrap();
    out
}
