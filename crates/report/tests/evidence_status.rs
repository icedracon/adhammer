//! v1 findings JSON Schema: the derived evidence `status` on each finding.

use adhammer_core::finding::{Category, Severity, WireLayer};
use adhammer_core::{Evidence, Finding, WireExchange};
use adhammer_report::{evidence_status, EvidenceStatus, Report, RiskConfig};

fn base(id: &str) -> Finding {
    Finding {
        id: id.into(),
        title: id.into(),
        category: Category::Anomalies,
        severity: Severity::High,
        mitre: vec![],
        affected: vec!["CN=x,DC=corp,DC=local".into()],
        detail: String::new(),
        evidence: vec![],
        impact: None,
        remediation: String::new(),
        weight_bonus: 0,
        exchange: Vec::new(),
    }
}

#[test]
fn status_derivation_covers_every_branch() {
    assert_eq!(
        evidence_status(&base("owed")),
        EvidenceStatus::ValidationOwed
    );

    let mut obs = base("obs");
    obs.evidence
        .push(Evidence::new("LDAP dc.corp.local", "msPKI-...=X"));
    assert_eq!(evidence_status(&obs), EvidenceStatus::Observed);

    let mut val = base("val");
    val.exchange.push(WireExchange::sent(
        WireLayer::Ldap,
        "LDAP search -> 1 entry",
    ));
    assert_eq!(evidence_status(&val), EvidenceStatus::Validated);

    let mut mixed = base("mixed");
    mixed.evidence.push(Evidence::new("src", "v"));
    mixed
        .exchange
        .push(WireExchange::sent(WireLayer::Ldap, "x"));
    assert_eq!(evidence_status(&mixed), EvidenceStatus::Validated);
}

#[test]
fn json_output_carries_each_status_string() {
    let mut obs = base("A-Observed");
    obs.evidence.push(Evidence::new("LDAP", "x"));
    let mut val = base("A-Validated");
    val.exchange
        .push(WireExchange::sent(WireLayer::Ldap, "exchange"));
    let owed = base("A-Owed");

    let report = Report::build(
        "corp.local",
        vec![obs, val, owed],
        vec![],
        (0, 0),
        &RiskConfig::default(),
    );
    let json = report.to_json();
    assert!(json.contains("\"schema_version\""));
    assert!(
        json.contains("\"status\": \"observed\""),
        "missing observed:\n{json}"
    );
    assert!(
        json.contains("\"status\": \"validated\""),
        "missing validated"
    );
    assert!(
        json.contains("\"status\": \"validation-owed\""),
        "missing validation-owed"
    );
}
