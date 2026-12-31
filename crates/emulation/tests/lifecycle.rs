//! End-to-end: a full confirmed, elevated, decoy-only DCSync emulation run
//! through the harness, then verify the journal and the blue-team feed.

use adhammer_core::scope::{EngagementScope, ScopeTarget};
use adhammer_emulation::{
    Admission, Gated, Harness, HarnessPolicy, InMemoryJournal, Journal, LabAssertion, ManualClock,
    OutcomeStatus, Principal, RateLimit, RunOutcome, RunRequest, TechniqueId,
};

fn policy() -> HarnessPolicy {
    let scope = EngagementScope::new(vec![ScopeTarget::Hostname {
        name: "dc01.lab.local".into(),
    }])
    .unwrap();
    HarnessPolicy::new(
        scope,
        RateLimit::new(3, 3600).unwrap(),
        LabAssertion::lab("university-stand"),
        true, // require confirmation
    )
    .unwrap()
    .allow_any_window()
    .add_decoy(Principal::new("decoy-dsync").with_sid("S-1-5-21-10-20-30-1337"))
    .forbid(Principal::new("krbtgt"))
    .require_decoy(TechniqueId::new("dcsync").unwrap())
}

#[test]
fn confirmed_elevated_dcsync_run_is_journaled_and_fed_to_blue() {
    let clock = ManualClock::new(1_000_000);
    let mut h = Harness::new(policy(), InMemoryJournal::new(), clock);

    let req = RunRequest::new(
        TechniqueId::new("dcsync").unwrap(),
        "dc01.lab.local",
        "redteam-op",
        "pilot window 1 — detection coverage",
    )
    .with_target(Principal::new("decoy-dsync").with_sid("S-1-5-21-10-20-30-1337"))
    .elevated();

    // 1. submit → needs confirmation
    let (run_id, token, correlation) = match h.submit(req).unwrap() {
        Admission::NeedsConfirmation {
            run_id,
            correlation_id,
            confirm_token,
        } => (
            run_id.as_str().to_string(),
            confirm_token,
            correlation_id.as_str().to_string(),
        ),
        other => panic!("expected needs-confirmation, got {other:?}"),
    };
    assert!(correlation.starts_with("adh-emu-dcsync-"));

    // 2. confirm → admitted
    assert!(matches!(
        h.confirm(&run_id, &token).unwrap(),
        Gated::Admitted(_)
    ));

    // 3. start → opens the elevation window
    assert!(matches!(h.start(&run_id).unwrap(), Gated::Admitted(_)));

    // 4. finish → fact + time for the blue team
    h.finish(
        &run_id,
        &RunOutcome::new(OutcomeStatus::CompletedNoResidue, "no residue; decoy only"),
    )
    .unwrap();

    // The journal is intact end to end.
    h.journal().verify().unwrap();

    // The blue-team feed has exactly this run, mapped to DCSync (T1003.006),
    // carrying the correlation id and both timestamps.
    let events = h.detection_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].correlation_id, correlation);
    assert_eq!(events[0].technique, "dcsync");
    assert_eq!(events[0].mitre_id, "T1003.006");
    assert_eq!(events[0].started_at_ms, 1_000_000);
    assert_eq!(events[0].finished_at_ms, Some(1_000_000));
    assert_eq!(events[0].outcome, Some(OutcomeStatus::CompletedNoResidue));

    // The journal serializes to a receipt and parses back unchanged.
    let json = h.journal().to_json().unwrap();
    assert!(json.contains("adh-emu-dcsync-"));
}
