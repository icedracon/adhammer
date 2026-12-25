//! Every report format must show the same evidence status as the JSON report.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use adhammer_core::finding::{Category, Severity, WireLayer};
use adhammer_core::{Evidence, Finding, WireExchange};
use adhammer_report::{Report, RiskConfig};

type Statuses = BTreeMap<String, String>;

fn finding(id: &str, severity: Severity) -> Finding {
    Finding {
        id: id.into(),
        title: format!("title of {id}"),
        category: Category::Anomalies,
        severity,
        mitre: vec![],
        affected: vec!["CN=x,DC=corp,DC=local".into()],
        detail: "detail".into(),
        evidence: vec![],
        impact: Some("impact".into()),
        remediation: format!("fix {id}"),
        weight_bonus: 0,
        exchange: Vec::new(),
    }
}

/// Two severities per status, so a renderer cannot pass by tying the status to the severity.
fn report() -> Report {
    let mut findings = Vec::new();
    for (n, severity) in [(1, Severity::Critical), (2, Severity::Info)] {
        findings.push(finding(&format!("T-Owed{n}"), severity));

        let mut observed = finding(&format!("T-Seen{n}"), severity);
        observed.evidence.push(Evidence::new("LDAP", "x"));
        findings.push(observed);

        let mut validated = finding(&format!("T-Proof{n}"), severity);
        validated.evidence.push(Evidence::new("LDAP", "x"));
        validated
            .exchange
            .push(WireExchange::sent(WireLayer::Ldap, "search"));
        findings.push(validated);
    }
    Report::build(
        "corp.local",
        findings,
        vec![],
        (0, 0),
        &RiskConfig::default(),
    )
}

fn json_statuses(report: &Report) -> Statuses {
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["id"].as_str().unwrap().to_string(),
                f["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// The wording people read, mapped back to the machine value used in JSON.
fn machine(label: &str) -> String {
    match label {
        "Observed" => "observed",
        "Validated" => "validated",
        "Validation owed" => "validation-owed",
        other => panic!("unknown evidence status label: {other:?}"),
    }
    .into()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text
        .split_once(start)
        .unwrap_or_else(|| panic!("{start:?} not found in:\n{text}"));
    rest.split_once(end).map_or(rest, |(inner, _)| inner)
}

#[test]
fn fixture_covers_all_three_statuses() {
    let statuses = json_statuses(&report());
    assert_eq!(statuses.len(), 6);
    for n in [1, 2] {
        assert_eq!(statuses[&format!("T-Owed{n}")], "validation-owed");
        assert_eq!(statuses[&format!("T-Seen{n}")], "observed");
        assert_eq!(statuses[&format!("T-Proof{n}")], "validated");
    }
}

#[test]
fn ndjson_matches_json() {
    let report = report();
    let got: Statuses = report
        .to_ndjson()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|event| event["type"] == "finding")
        .map(|event| {
            let f = &event["finding"];
            (
                f["id"].as_str().unwrap().to_string(),
                f["status"].as_str().unwrap_or("missing").to_string(),
            )
        })
        .collect();
    assert_eq!(got, json_statuses(&report));
}

#[test]
fn html_matches_json() {
    let report = report();
    let html = report.to_html();
    let got: Statuses = html
        .split(r#"<article class="job""#)
        .skip(1)
        .map(|card| {
            let card = card.split("</article>").next().unwrap();
            let id = between(card, r#"<div class="meta"><code>"#, "</code>");
            let chip = between(card, "<span class=\"state state-", "</span>");
            let (class, label) = chip.split_once("\">").unwrap();
            assert_eq!(class, machine(label), "class and label disagree on {id}");
            (id.to_string(), machine(label))
        })
        .collect();
    assert_eq!(got, json_statuses(&report));

    let top = between(&html, r#"<article class="job""#, "</summary>");
    assert!(top.contains(r#"<span class="state state-"#), "{top}");

    let legend = between(&html, r#"<details class="legend">"#, "</details>");
    for state in adhammer_report::EvidenceStatus::ALL {
        assert!(
            legend.contains(&format!("<b>{}</b> (2)", state.label())),
            "{legend}"
        );
        assert!(legend.contains(state.meaning()));
    }
}

#[test]
fn markdown_matches_json() {
    let report = report();
    let got: Statuses = report
        .to_markdown()
        .split("\n### ")
        .skip(1)
        .map(|section| {
            let id = section.split(" — ").next().unwrap();
            (
                id.to_string(),
                machine(between(section, "- Evidence status: ", "\n")),
            )
        })
        .collect();
    assert_eq!(got, json_statuses(&report));
}

#[test]
fn text_summary_matches_json() {
    let report = report();
    let text = report.to_text_summary(usize::MAX);
    let got: Statuses = text
        .split("\n  [")
        .skip(1)
        .map(|block| {
            let id = between(block, "title of ", " - ");
            (id.to_string(), machine(between(block, "status: ", "\n")))
        })
        .collect();
    assert_eq!(got, json_statuses(&report));
    assert!(
        text.contains("By evidence status: Observed=2  Validated=2  Validation owed=2\n"),
        "{text}"
    );
}

#[test]
fn xlsx_matches_json() {
    let report = report();
    let mut book = zip::ZipArchive::new(Cursor::new(report.to_xlsx().unwrap())).unwrap();
    let mut read = |name: &str| {
        let mut xml = String::new();
        book.by_name(name)
            .unwrap()
            .read_to_string(&mut xml)
            .unwrap();
        xml
    };
    let strings: Vec<String> = read("xl/sharedStrings.xml")
        .split("<si>")
        .skip(1)
        .map(|si| {
            let text = between(si, "<t", "</t>");
            text.split_once('>').unwrap().1.to_string()
        })
        .collect();
    let rows: Vec<Vec<String>> = read("xl/worksheets/sheet2.xml")
        .split("<row ")
        .skip(1)
        .map(|row| {
            // Empty cells are left out of the file, so place each one by its address.
            let mut cells = Vec::new();
            for cell in row.split("<c r=\"").skip(1) {
                let index: usize = between(cell, "<v>", "</v>").parse().unwrap();
                let at = usize::from(cell.as_bytes()[0] - b'A');
                cells.resize(cells.len().max(at + 1), String::new());
                cells[at] = strings[index].clone();
            }
            cells
        })
        .collect();
    let column = |name: &str| {
        rows[0]
            .iter()
            .position(|h| h == name)
            .unwrap_or_else(|| panic!("no {name:?} column in {:?}", rows[0]))
    };
    assert_eq!(
        rows[0],
        [
            "id",
            "severity",
            "category",
            "title",
            "affected",
            "mitre",
            "detail",
            "impact",
            "remediation",
            "evidence_status",
        ],
        "new columns go last, so that readers by position keep working"
    );
    let (id, status) = (column("id"), column("evidence_status"));
    let got: Statuses = rows[1..]
        .iter()
        .map(|row| (row[id].clone(), machine(&row[status])))
        .collect();
    assert_eq!(got, json_statuses(&report));
}
