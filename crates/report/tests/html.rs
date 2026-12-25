use adhammer_core::{
    finding::Category, snapshot::DomainInfo, AdObject, Evidence, Finding, Mitre, Severity,
    Snapshot, WireExchange, WireLayer,
};
use adhammer_graph::{AttackPath, Step};
use adhammer_report::{
    baseline::{DiffEntry, DiffSummary, SevChange},
    BaselineDiff, CheckCoverage, CompositeChain, Report, RiskConfig,
};

fn finding(id: &str) -> Finding {
    Finding {
        id: id.into(),
        title: "Finding title".into(),
        category: Category::Anomalies,
        severity: Severity::High,
        mitre: Vec::new(),
        affected: vec!["CN=Example,DC=local".into()],
        detail: "Finding detail".into(),
        evidence: Vec::new(),
        exchange: Vec::new(),
        impact: Some("Finding impact".into()),
        remediation: "Read this. Then check that.".into(),
        weight_bonus: 0,
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report::build("local", findings, vec![], (2, 1), &RiskConfig::default())
}

fn path(i: usize) -> AttackPath {
    AttackPath {
        principal: format!("user{i}"),
        principal_sid: format!("sid{i}"),
        target: "team".into(),
        cost: 1,
        steps: vec![Step {
            from: format!("user{i}"),
            from_sid: format!("sid{i}"),
            edge: "MemberOf",
            to: "team".into(),
            to_sid: "team-sid".into(),
            impact: "impact",
            mitigation: "mitigation",
            command: None,
        }],
    }
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    s.split_once(start).unwrap().1.split_once(end).unwrap().0
}

#[test]
fn all_string_inputs_stay_text() {
    const BAD: &str = r#""'><img src=x onerror=bad()>&</script><script>bad()</script>"#;
    let hostile = |key: &str| format!("{key}{BAD}");
    let mut f = finding(&hostile("id"));
    f.title = hostile("title");
    f.detail = hostile("detail");
    f.affected = vec![hostile("object")];
    f.mitre = vec![Mitre { id: BAD, name: BAD }];
    f.evidence = vec![Evidence::new(hostile("source"), hostile("value"))];
    f.impact = Some(hostile("impact"));
    f.remediation = hostile("fix");
    let mut wire = WireExchange::recv(WireLayer::Ldap, hostile("summary"));
    wire.raw_hex = Some(hostile("hex"));
    f.exchange.push(wire);
    let mut r = report(vec![f]);
    r.domain = hostile("domain");
    r.category_scores.insert(BAD, 10);
    r.top_paths = vec![AttackPath {
        principal: hostile("principal"),
        principal_sid: hostile("principal-sid"),
        target: hostile("target"),
        cost: 1,
        steps: vec![Step {
            from: hostile("from"),
            from_sid: hostile("from-sid"),
            edge: BAD,
            to: hostile("to"),
            to_sid: hostile("to-sid"),
            impact: BAD,
            mitigation: BAD,
            command: Some(hostile("command")),
        }],
    }];
    r.coverage = vec![CheckCoverage {
        id: hostile("check"),
        title: hostile("check-title"),
        findings: 0,
        hypothetical_impact: hostile("hypothetical"),
        remediation: hostile("guidance"),
        mitre: vec![hostile("technique")],
        control_areas: vec![hostile("area")],
        kill_chain_phase: hostile("phase"),
    }];
    r.composite_chains = vec![CompositeChain {
        title: BAD,
        impact: BAD,
        requires: vec![BAD],
        present: true,
    }];
    r.baseline_diff = Some(BaselineDiff {
        baseline: hostile("baseline"),
        summary: DiffSummary {
            new: 1,
            resolved: 1,
            severity_changed: 1,
            unchanged: 0,
        },
        new: vec![DiffEntry {
            id: hostile("new-id"),
            object: hostile("new-object"),
            severity: hostile("new-level"),
        }],
        resolved: vec![DiffEntry {
            id: hostile("old-id"),
            object: hostile("old-object"),
            severity: hostile("old-level"),
        }],
        severity_changed: vec![SevChange {
            id: hostile("changed-id"),
            object: hostile("changed-object"),
            from: hostile("old"),
            to: hostile("new"),
        }],
    });
    r.bh_svg = format!(
        r#"<svg onload = "bad()">{BAD}<image href="https://invalid.example/x"/><g data-sid="abc" transform="translate(1,2)"><title>Δ &amp; &lt;Test&gt; · abc · tier0=true</title></g></svg>"#
    );
    let html = r.to_html();
    assert_eq!(html.matches("<script>").count(), 1);
    assert_eq!(html.matches("</script>").count(), 1);
    assert_eq!(html.matches("<img ").count(), 1);
    assert!(!html.contains("invalid.example") && !html.contains("onload =") && !html.contains(BAD));
    for key in [
        "id",
        "title",
        "detail",
        "object",
        "source",
        "value",
        "impact",
        "fix",
        "summary",
        "hex",
        "domain",
        "principal",
        "principal-sid",
        "target",
        "from",
        "from-sid",
        "to",
        "to-sid",
        "command",
        "check",
        "check-title",
        "hypothetical",
        "guidance",
        "technique",
        "area",
        "phase",
        "baseline",
        "new-id",
        "new-object",
        "new-level",
        "old-id",
        "old-object",
        "old-level",
        "changed-id",
        "changed-object",
        "old",
        "new",
    ] {
        assert!(
            html.contains(&format!(
                "{key}&quot;&#39;&gt;&lt;img src=x onerror=bad()&gt;&amp;&lt;/script&gt;"
            )),
            "{key}"
        );
    }
    assert!(html.contains("Δ &amp; &lt;Test&gt;"));
    assert!(html.contains(r#"<td data-label="SID">abc</td>"#));
    assert!(html.contains("Check who relies on this link before making changes."));
}

#[test]
fn empty_partial_and_missing_coverage_are_distinct() {
    let mut r = report(vec![]);
    let empty = r.to_html();
    assert!(empty.contains("Inconclusive") && empty.contains("No checks were recorded."));
    assert!(!empty.contains("No findings were reported."));
    r = r.with_coverage(vec![("A-FunctionalLevel", 0), ("A-DsHeuristics", 0)]);
    r.coverage[0].title = "Service not installed".into();
    r.coverage[1].title = "Host not present".into();
    let html = r.to_html();
    for phrase in [
        "No findings were reported.",
        "This is not an all-clear.",
        "2 checks could not fully exercise their target.",
        "What this check looks for",
        "What it would mean",
        "Remediation",
        "Control area",
        "Kill-chain phase",
    ] {
        assert!(html.contains(phrase), "{phrase}");
    }
    r.coverage.clear();
    r.findings.push(finding("unknown"));
    let html = r.to_html();
    assert!(html.contains("Inconclusive") && html.contains("Finding title"));
}

#[test]
fn large_reports_keep_the_last_object_and_last_path() {
    let mut f = finding("unknown");
    f.affected = (1..=5000).map(|i| format!("object-{i}")).collect();
    let mut r = report(vec![f]).with_coverage(vec![("unknown", 1)]);
    r.top_paths = (1..=200).map(path).collect();
    let html = r.to_html();
    assert!(html.contains("Show all 5,000 objects"));
    assert!(html.contains("<li>object-5000</li>"));
    assert_eq!(html.matches("<li>object-").count(), 5000);
    assert!(html.contains("Drawing shows 6 of 200 paths."));
    let paths = between(&html, r#"<ol class="paths">"#, "</ol>");
    assert_eq!(paths.matches("<li>").count(), 200);
    assert!(paths.contains(r#"title="sid200">user200</bdi>"#));
}

#[test]
fn baseline_is_complete_and_chains_are_visible_beside_paths() {
    let mut r = report(vec![finding("A-Esc8"), finding("A-X")]).with_coverage(vec![("A-X", 1)]);
    r.top_paths = vec![path(1)];
    let mut old = finding("previous");
    old.affected = (1..=75).map(|i| format!("previous-{i:02}")).collect();
    let mut changed = finding("A-X");
    changed.severity = Severity::Low;
    let html = r
        .with_baseline(&report(vec![old, changed]).to_json(), "earlier")
        .unwrap()
        .to_html();
    let overview = between(&html, r#"<section id="overview">"#, "</section>");
    assert!(overview.contains("1 new, 75 resolved, 1 severity changed"));
    let chain = overview.split_once(r#"<aside class="chains">"#).unwrap();
    assert!(chain.0.contains("Access paths"));
    assert!(
        chain.1.contains("Coercion + ADCS ESC8")
            && chain.1.contains("Requires <code>A-Esc8</code>")
    );
    assert_eq!(html.matches(r#"<aside class="chains">"#).count(), 1);
    let comparison = between(&html, r#"id="comparison">"#, "</details>");
    for text in [
        "previous-75",
        "A-Esc8",
        "A-X",
        "Low",
        "High",
        "Compared with earlier",
    ] {
        assert!(comparison.contains(text), "{text}");
    }
}

#[test]
fn wire_and_commands_are_closed_and_escaped() {
    let f = finding("A-Esc1-ms-crtd")
        .with_wire(
            WireExchange::sent(WireLayer::Ldap, "one & two")
                .with_opnum(12)
                .with_raw_bytes(&[0xab, 0xcd]),
        )
        .with_wire(WireExchange::recv(WireLayer::Ldap, "<reply>"));
    let mut r = report(vec![f]).with_coverage(vec![("A-Esc1-ms-crtd", 1)]);
    let mut route = path(1);
    route.steps[0].command = Some("sample <name>".into());
    r.top_paths.push(route);
    let html = r.to_html();
    let frames = between(&html, r#"<details class="wire">"#, "</details>");
    for text in [
        "Sent →",
        "Received ←",
        "Ldap",
        "opnum=12",
        "one &amp; two",
        "&lt;reply&gt;",
        "abcd",
    ] {
        assert!(frames.contains(text), "{text} {frames}");
    }
    assert_eq!(
        html.matches(r#"<details class="next"><summary>Next</summary><code>"#)
            .count(),
        2
    );
    assert!(between(&html, r#"id="paths">"#, "</ol>").contains("sample &lt;name&gt;"));
    assert!(between(&html, r#"<article class="job""#, "</article>").contains("attack icpr-esc1"));
    assert!(!between(&html, r#"data-index=""#, r#"">"#).contains("attack icpr-esc1"));
    assert!(
        html.contains("state-validated") && html.contains("Read this.</li><li>Then check that.")
    );
}

#[test]
fn deterministic_embedded_document_has_no_handlers_or_template_tokens() {
    let mut r = report(vec![finding("A-Esc1")]).with_coverage(vec![("A-Esc1", 1)]);
    r.top_paths = vec![path(1)];
    let html = r.to_html();
    let without_date = |s: String| s.replace(between(&s, "<time>", "</time>"), "");
    assert_eq!(without_date(html.clone()), without_date(r.to_html()));
    assert!(html.contains(&format!(
        r#"<code class="fingerprint">{}</code>"#,
        r.content_hash()
    )));
    assert!(html.contains("SIL Open Font License 1.1"));
    assert_eq!(html.matches("url(data:font/woff2;base64,").count(), 2);
    assert!(html.contains("src=\"data:image/webp;base64,"));
    assert!(!html.contains("__") && !html.contains("{from}") && !html.contains("{to}"));
    for url in ["http://", "https://"] {
        for (pos, _) in html.match_indices(url) {
            assert!(
                html[..pos].ends_with("Authors ("),
                "only font copyright comments may name URLs"
            );
        }
    }
    for tag in html
        .split('<')
        .skip(1)
        .filter_map(|s| s.split_once('>').map(|(tag, _)| tag))
    {
        for token in tag.split_ascii_whitespace().skip(1) {
            if let Some((name, _)) = token.split_once('=') {
                assert!(!name.to_ascii_lowercase().starts_with("on"), "{name}");
            }
        }
    }
}

#[test]
fn principal_graph_is_a_text_table() {
    let svg = r#"<svg><g id="bh-scene"><line data-from="a" data-to="b" x1="100" y1="100" x2="400" y2="100"><title>A → B</title></line>
    <g data-sid="a" transform="translate(100,100)"><title>A · a · tier0=false</title></g>
    <g data-sid="b" transform="translate(400,100)"><title>B · b · tier0=true</title></g>
    </g><script>untrusted()</script></svg>"#;
    let html = report(vec![]).with_bh_svg(svg.into()).to_html();
    let graph = between(&html, r#"id="principals">"#, "</details>");
    assert!(!graph.contains("<svg"));
    assert!(graph.contains("Principal graph · 2 principals, 1 link"));
    assert!(graph.contains(r#"<td data-label="Link">A → B</td>"#));
    assert!(!html.contains("untrusted()"));
}

#[test]
fn repeated_link_counts_once_and_templates_do_not_expand_principal_names() {
    let mut r = report(vec![finding("X-Other")]).with_coverage(vec![("X-Other", 1)]);
    let mut first = path(1);
    first.steps[0].from = "a{to}".into();
    first.steps.push(first.steps[0].clone());
    r.top_paths = vec![first, path(2)];
    let html = r.to_html();
    assert!(html.contains("<h1>Start with a{to} in team.</h1>"));
    assert!(html.contains("1 of the 2 listed paths uses this link."));
    assert!(html.contains("<b>1 still open</b> · user2 → team"));
    assert_eq!(html.matches("class=\"answer choice").count(), 2);
}

#[test]
fn gates_open_for_findings_that_carry_a_more_specific_id() {
    for (check, id) in [
        ("A-AdcsEsc", "A-Esc1-ms-crtd"),
        ("A-AdcsCa", "A-CaExpiry"),
        ("A-AdcsCa", "A-Esc8"),
        ("P-Exchange", "P-ExchangeDomainWrite"),
        ("P-Sccm", "P-SccmDeployed"),
        ("P-SidHistory", "P-SidHistoryPriv"),
    ] {
        let html = report(vec![finding(id)])
            .with_coverage(vec![(check, 1), ("T-SidFiltering", 0)])
            .to_html();
        assert!(html.contains("1 open · 1 closed"), "{id}");
        assert!(!html.contains("recorded · No matching fix"), "{id}");
        assert!(html.contains(r##"href="#fix-1" aria-label=""##), "{id}");
        // A finding from a live probe does not open a check that found nothing itself.
        let html = report(vec![finding(id)])
            .with_coverage(vec![(check, 0)])
            .to_html();
        assert!(html.contains("0 open · 1 closed"), "{id}");
    }
}

#[test]
fn path_icons_follow_the_object_class_and_never_guess() {
    // A group that starts a path must not look like a person; an unknown object stays neutral.
    let object = |rid: u8, classes: &[&str]| {
        let mut o = AdObject::default();
        o.attrs.insert(
            "objectClass".into(),
            classes.iter().map(|c| (*c).to_string()).collect(),
        );
        let mut sid = vec![1, 1, 0, 0, 0, 0, 0, 5];
        sid.extend([rid, 0, 0, 0]);
        o.bin.insert("objectSid".into(), vec![sid]);
        o
    };
    let snap = Snapshot::new(
        DomainInfo::default(),
        vec![
            object(1, &["top", "group"]),
            object(2, &["top", "person", "user"]),
            object(3, &["user", "computer"]),
            object(4, &["user", "computer", "msDS-GroupManagedServiceAccount"]),
        ],
    );
    for (sid, name, icon) in [
        ("S-1-5-1", "ops", "group"),
        ("S-1-5-2", "alice", "account"),
        ("S-1-5-3", "SRV$", "machine"),
        ("S-1-5-4", "gmsa$", "account"),
        ("S-1-5-9", "stranger", "object"),
    ] {
        let mut p = path(1);
        p.principal = name.into();
        p.principal_sid = sid.into();
        p.steps[0].from = name.into();
        p.steps[0].from_sid = sid.into();
        let mut r = report(vec![finding("X-Other")]).with_coverage(vec![("X-Other", 1)]);
        r.top_paths = vec![p];
        let html = r.to_html_with(&snap);
        assert_eq!(
            html.matches(&format!(r#"class="node {icon}""#)).count(),
            2,
            "{name}"
        );
    }
}
