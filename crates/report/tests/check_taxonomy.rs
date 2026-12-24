//! WS-CTRLMAP gate: every registry check is described and tagged. It lives here because this
//! crate can see both the registry (`adhammer-checks`) and the table (`adhammer-core`).

use adhammer_report::{describe_check, CONTROL_AREAS, KILL_CHAIN_PHASES};

/// Every check in the registry must carry ≥1 valid control-area code + a valid
/// kill-chain phase. A future check that ships without either will fail this gate
/// and cannot merge until it is tagged (same discipline as WS-PROOF-70 for
/// `evidence`/`impact` and WS-WPT for `exchange`).
#[test]
fn every_check_has_control_areas_and_phase() {
    for id in adhammer_checks::registry_ids() {
        let meta = describe_check(id);
        if meta.title.is_empty() {
            panic!(
                "check id `{id}` from registry_ids() has no CheckMeta entry — add it \
                 to describe() in crates/core/src/check_meta.rs"
            );
        }
        assert!(
            !meta.control_areas.is_empty(),
            "check `{id}` (`{}`) has empty control_areas — add ≥1 ADP-NN code",
            meta.title
        );
        assert!(
            !meta.kill_chain_phase.is_empty(),
            "check `{id}` (`{}`) has empty kill_chain_phase — pick one of {:?}",
            meta.title,
            KILL_CHAIN_PHASES,
        );
    }
}

/// Every `control_areas` tag must be one of the codes declared in `CONTROL_AREAS`.
/// Prevents typos / drift and forces new codes to be documented in the constant
/// (and, by convention, in `docs/CONTROL_AREAS.md`) before use.
#[test]
fn all_control_area_tags_are_declared() {
    for id in adhammer_checks::registry_ids() {
        let meta = describe_check(id);
        for area in meta.control_areas {
            assert!(
                CONTROL_AREAS.contains(area),
                "check `{id}` references undeclared control area `{area}` — \
                 add it to CONTROL_AREAS + docs/CONTROL_AREAS.md first"
            );
        }
    }
}

/// Every `kill_chain_phase` must be one of the accepted phases in `KILL_CHAIN_PHASES`.
#[test]
fn all_kill_chain_phases_are_declared() {
    for id in adhammer_checks::registry_ids() {
        let meta = describe_check(id);
        assert!(
            KILL_CHAIN_PHASES.contains(&meta.kill_chain_phase),
            "check `{id}` uses undeclared kill-chain phase `{}` — pick one of {:?}",
            meta.kill_chain_phase,
            KILL_CHAIN_PHASES,
        );
    }
}
