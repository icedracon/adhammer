//! The harness: it admits, confirms, starts, and finishes runs, enforcing every
//! safety control fail-closed and journaling each step.
//!
//! Lifecycle of one run:
//!
//! ```text
//!   submit ──▶ (gates) ──▶ NeedsConfirmation ──confirm──▶ Admitted
//!      │                        │                            │
//!      └────── Denied ◀─────────┘                      start ▼
//!                                                        Started ──finish──▶ done
//!                                                           └────abort──────▶ done
//! ```
//!
//! Without `require_confirmation`, `submit` returns `Admitted` directly. Every
//! transition is a journal entry.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::clock::Clock;
use crate::error::{Denial, DenyReason, EmulationError};
use crate::journal::{Journal, JournalRecord, RecordKind};
use crate::model::{CorrelationId, DetectionEvent, Elevation, RunId, RunOutcome, RunRequest};
use crate::policy::HarnessPolicy;
use crate::technique::{catalog, Technique, TechniqueId};

/// Gate names, as written into the journal.
mod gate_name {
    pub const STOP: &str = "stop";
    pub const LAB: &str = "lab";
    pub const SCOPE: &str = "scope";
    pub const FORBIDDEN: &str = "forbidden-object";
    pub const DECOY: &str = "decoy";
    pub const ELEVATION: &str = "elevation";
    pub const WINDOW: &str = "window";
    pub const RATE: &str = "rate";
}

/// A clonable kill switch. Tripping it stops the harness admitting, confirming,
/// or starting anything further; it cannot abort an operation the executor has
/// already handed to the network — the executor polls it.
#[derive(Clone, Debug, Default)]
pub struct StopSwitch(Arc<AtomicBool>);

impl StopSwitch {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
    /// Engage the stop.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    /// Clear the stop (e.g. a new approved window opens).
    pub fn reset(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Proof that a run may execute now.
#[derive(Clone, Debug)]
pub struct RunTicket {
    pub run_id: RunId,
    pub correlation_id: CorrelationId,
    pub technique: TechniqueId,
}

/// Outcome of [`Harness::submit`].
#[derive(Debug)]
pub enum Admission {
    /// Admitted; execute and then [`Harness::start`]/[`Harness::finish`].
    Admitted(RunTicket),
    /// Gates passed but confirmation is required. Echo `confirm_token` back via
    /// [`Harness::confirm`].
    NeedsConfirmation {
        run_id: RunId,
        correlation_id: CorrelationId,
        confirm_token: String,
    },
    /// A gate refused the run.
    Denied(Denial),
}

/// Outcome of [`Harness::confirm`] or [`Harness::start`] (no confirmation
/// branch).
#[derive(Debug)]
pub enum Gated {
    Admitted(RunTicket),
    Denied(Denial),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RunState {
    AwaitingConfirmation,
    Admitted,
    Started,
    Done,
}

struct TrackedRun {
    correlation_id: String,
    technique: TechniqueId,
    confirm_token: Option<String>,
    state: RunState,
}

/// Sliding-window admitted-run accounting.
#[derive(Default)]
struct RateState {
    admitted_ms: Vec<u64>,
}

impl RateState {
    fn prune(&mut self, now_ms: u64, per_secs: u64) {
        let floor = now_ms.saturating_sub(per_secs.saturating_mul(1000));
        self.admitted_ms.retain(|&t| t >= floor);
    }
    fn would_exceed(&mut self, now_ms: u64, max_runs: u32, per_secs: u64) -> bool {
        self.prune(now_ms, per_secs);
        self.admitted_ms.len() as u32 >= max_runs
    }
    fn record(&mut self, now_ms: u64) {
        self.admitted_ms.push(now_ms);
    }
}

struct GateEval {
    name: &'static str,
    reason: Option<DenyReason>,
}

/// The emulation safety harness.
pub struct Harness<J: Journal, C: Clock> {
    policy: HarnessPolicy,
    journal: J,
    clock: C,
    stop: StopSwitch,
    rate: RateState,
    techniques: BTreeMap<TechniqueId, Technique>,
    tracked: BTreeMap<String, TrackedRun>,
    counter: u64,
}

impl<J: Journal, C: Clock> Harness<J, C> {
    /// Build a harness seeded with the catalogued techniques
    /// ([`catalog::all`]). Register more with [`Harness::register_technique`].
    pub fn new(policy: HarnessPolicy, journal: J, clock: C) -> Self {
        let mut techniques = BTreeMap::new();
        for t in catalog::all() {
            techniques.insert(t.id.clone(), t);
        }
        Self {
            policy,
            journal,
            clock,
            stop: StopSwitch::new(),
            rate: RateState::default(),
            techniques,
            tracked: BTreeMap::new(),
            counter: 0,
        }
    }

    /// Add or replace a technique descriptor.
    pub fn register_technique(&mut self, technique: Technique) {
        self.techniques.insert(technique.id.clone(), technique);
    }

    /// A clone of the stop switch, for a UI or watchdog thread.
    #[must_use]
    pub fn stop_switch(&self) -> StopSwitch {
        self.stop.clone()
    }

    /// Read-only access to the journal (to verify or export it).
    pub fn journal(&self) -> &J {
        &self.journal
    }

    fn within_window(&self, now_ms: u64) -> bool {
        // Fail-closed: no window means no run is allowed.
        self.policy.windows.iter().any(|w| w.contains(now_ms))
    }

    fn evaluate_gates(
        &mut self,
        req: &RunRequest,
        technique: &Technique,
        now_ms: u64,
    ) -> Vec<GateEval> {
        let mut gates = Vec::new();

        let stopped = self.stop.is_stopped();
        gates.push(GateEval {
            name: gate_name::STOP,
            reason: stopped.then_some(DenyReason::Stopped),
        });

        gates.push(GateEval {
            name: gate_name::LAB,
            reason: (!self.policy.lab.asserted).then_some(DenyReason::NotLab),
        });

        let in_scope = self.policy.scope.allows(req.host, req.hostname.as_deref());
        gates.push(GateEval {
            name: gate_name::SCOPE,
            reason: (!in_scope).then_some(DenyReason::OutOfScope),
        });

        let forbidden = req
            .target_principal
            .as_ref()
            .is_some_and(|p| self.policy.is_forbidden(p));
        gates.push(GateEval {
            name: gate_name::FORBIDDEN,
            reason: forbidden.then(|| DenyReason::ForbiddenObject {
                principal: req
                    .target_principal
                    .as_ref()
                    .map_or_else(String::new, |p| p.sam.clone()),
            }),
        });

        let decoy_ok = if self.policy.is_decoy_only(&technique.id) {
            req.target_principal
                .as_ref()
                .is_some_and(|p| self.policy.is_decoy(p))
        } else {
            true
        };
        gates.push(GateEval {
            name: gate_name::DECOY,
            reason: (!decoy_ok).then(|| DenyReason::DecoyRequired {
                technique: technique.id.as_str().to_string(),
            }),
        });

        let elevation_ok =
            !technique.requires_elevation || req.elevation == Elevation::ElevatedForRun;
        gates.push(GateEval {
            name: gate_name::ELEVATION,
            reason: (!elevation_ok).then(|| DenyReason::ElevationNotAuthorized {
                technique: technique.id.as_str().to_string(),
            }),
        });

        let window_ok = self.within_window(now_ms);
        gates.push(GateEval {
            name: gate_name::WINDOW,
            reason: (!window_ok).then_some(DenyReason::OutsideWindow),
        });

        let rate = self.policy.rate;
        let rate_exceeded = self.rate.would_exceed(now_ms, rate.max_runs, rate.per_secs);
        gates.push(GateEval {
            name: gate_name::RATE,
            reason: rate_exceeded.then_some(DenyReason::RateLimited {
                max_runs: rate.max_runs,
                per_secs: rate.per_secs,
            }),
        });

        gates
    }

    fn record(
        &mut self,
        run_id: &str,
        correlation_id: &str,
        technique: &str,
        kind: RecordKind,
        now_ms: u64,
    ) -> Result<(), EmulationError> {
        self.journal.append(
            JournalRecord {
                run_id: run_id.to_string(),
                correlation_id: correlation_id.to_string(),
                technique: technique.to_string(),
                kind,
            },
            now_ms,
        )?;
        Ok(())
    }

    /// Submit a run for gating.
    ///
    /// # Errors
    /// [`EmulationError::InvalidTechniqueId`] for an unregistered technique;
    /// [`EmulationError::Journal`] if an entry cannot be written.
    pub fn submit(&mut self, req: RunRequest) -> Result<Admission, EmulationError> {
        let technique = self
            .techniques
            .get(&req.technique)
            .cloned()
            .ok_or_else(|| {
                EmulationError::InvalidTechniqueId(format!("unknown technique: {}", req.technique))
            })?;
        let now = self.clock.unix_millis();
        self.counter += 1;
        let n = self.counter;
        let run_id = format!("run-{n}");
        let tech_id = technique.id.as_str().to_string();
        let correlation_id = format!("adh-emu-{tech_id}-{now}-{n}");

        let target = req.target_principal.as_ref().map(|p| p.sam.clone());
        self.record(
            &run_id,
            &correlation_id,
            &tech_id,
            RecordKind::Submitted {
                operator: req.operator.clone(),
                reason: req.reason.clone(),
                elevation: req.elevation,
                target,
            },
            now,
        )?;

        let gates = self.evaluate_gates(&req, &technique, now);
        let mut first_deny: Option<DenyReason> = None;
        for g in &gates {
            self.record(
                &run_id,
                &correlation_id,
                &tech_id,
                RecordKind::Gate {
                    gate: g.name.to_string(),
                    allowed: g.reason.is_none(),
                    reason: g.reason.as_ref().map(ToString::to_string),
                },
                now,
            )?;
            if first_deny.is_none() {
                first_deny.clone_from(&g.reason);
            }
        }

        if let Some(reason) = first_deny {
            self.record(
                &run_id,
                &correlation_id,
                &tech_id,
                RecordKind::Denied {
                    reason: reason.to_string(),
                },
                now,
            )?;
            return Ok(Admission::Denied(Denial {
                reason,
                run_id: run_id.clone(),
            }));
        }

        if self.policy.require_confirmation {
            let token = confirm_token(&run_id, now, n);
            self.tracked.insert(
                run_id.clone(),
                TrackedRun {
                    correlation_id: correlation_id.clone(),
                    technique: technique.id.clone(),
                    confirm_token: Some(token.clone()),
                    state: RunState::AwaitingConfirmation,
                },
            );
            self.record(
                &run_id,
                &correlation_id,
                &tech_id,
                RecordKind::AwaitingConfirmation,
                now,
            )?;
            return Ok(Admission::NeedsConfirmation {
                run_id: RunId::from_raw(run_id),
                correlation_id: CorrelationId::from_raw(correlation_id),
                confirm_token: token,
            });
        }

        self.rate.record(now);
        self.tracked.insert(
            run_id.clone(),
            TrackedRun {
                correlation_id: correlation_id.clone(),
                technique: technique.id.clone(),
                confirm_token: None,
                state: RunState::Admitted,
            },
        );
        self.record(
            &run_id,
            &correlation_id,
            &tech_id,
            RecordKind::Admitted,
            now,
        )?;
        Ok(Admission::Admitted(RunTicket {
            run_id: RunId::from_raw(run_id),
            correlation_id: CorrelationId::from_raw(correlation_id),
            technique: technique.id,
        }))
    }

    /// Confirm a run that is awaiting confirmation. Re-checks the
    /// time-sensitive gates (stop, window, rate), because time passed since
    /// submission.
    ///
    /// # Errors
    /// [`EmulationError::UnknownRun`], [`EmulationError::NotAwaitingConfirmation`],
    /// [`EmulationError::BadConfirmation`], or a journal error.
    pub fn confirm(&mut self, run_id: &str, token: &str) -> Result<Gated, EmulationError> {
        let now = self.clock.unix_millis();
        let (correlation_id, technique) = {
            let tracked = self
                .tracked
                .get(run_id)
                .ok_or_else(|| EmulationError::UnknownRun(run_id.to_string()))?;
            if tracked.state != RunState::AwaitingConfirmation {
                return Err(EmulationError::NotAwaitingConfirmation(run_id.to_string()));
            }
            match &tracked.confirm_token {
                Some(t) if t == token => {}
                _ => return Err(EmulationError::BadConfirmation(run_id.to_string())),
            }
            (tracked.correlation_id.clone(), tracked.technique.clone())
        };
        let tech_id = technique.as_str().to_string();

        let rate = self.policy.rate;
        let reason = if self.stop.is_stopped() {
            Some(DenyReason::Stopped)
        } else if !self.within_window(now) {
            Some(DenyReason::OutsideWindow)
        } else if self.rate.would_exceed(now, rate.max_runs, rate.per_secs) {
            Some(DenyReason::RateLimited {
                max_runs: rate.max_runs,
                per_secs: rate.per_secs,
            })
        } else {
            None
        };

        if let Some(reason) = reason {
            self.record(
                run_id,
                &correlation_id,
                &tech_id,
                RecordKind::Denied {
                    reason: reason.to_string(),
                },
                now,
            )?;
            if let Some(t) = self.tracked.get_mut(run_id) {
                t.state = RunState::Done;
                t.confirm_token = None;
            }
            return Ok(Gated::Denied(Denial {
                reason,
                run_id: run_id.to_string(),
            }));
        }

        self.rate.record(now);
        if let Some(t) = self.tracked.get_mut(run_id) {
            t.state = RunState::Admitted;
            t.confirm_token = None;
        }
        self.record(run_id, &correlation_id, &tech_id, RecordKind::Admitted, now)?;
        Ok(Gated::Admitted(RunTicket {
            run_id: RunId::from_raw(run_id.to_string()),
            correlation_id: CorrelationId::from_raw(correlation_id),
            technique,
        }))
    }

    /// Open the execution (and elevation) window for an admitted run. Gives the
    /// stop switch one last check.
    ///
    /// # Errors
    /// [`EmulationError::UnknownRun`] or [`EmulationError::NotStartable`].
    pub fn start(&mut self, run_id: &str) -> Result<Gated, EmulationError> {
        let now = self.clock.unix_millis();
        let (correlation_id, technique) = {
            let tracked = self
                .tracked
                .get(run_id)
                .ok_or_else(|| EmulationError::UnknownRun(run_id.to_string()))?;
            if tracked.state != RunState::Admitted {
                return Err(EmulationError::NotStartable(run_id.to_string()));
            }
            (tracked.correlation_id.clone(), tracked.technique.clone())
        };
        let tech_id = technique.as_str().to_string();

        if self.stop.is_stopped() {
            self.record(run_id, &correlation_id, &tech_id, RecordKind::Stopped, now)?;
            if let Some(t) = self.tracked.get_mut(run_id) {
                t.state = RunState::Done;
            }
            return Ok(Gated::Denied(Denial {
                reason: DenyReason::Stopped,
                run_id: run_id.to_string(),
            }));
        }

        if let Some(t) = self.tracked.get_mut(run_id) {
            t.state = RunState::Started;
        }
        self.record(run_id, &correlation_id, &tech_id, RecordKind::Started, now)?;
        Ok(Gated::Admitted(RunTicket {
            run_id: RunId::from_raw(run_id.to_string()),
            correlation_id: CorrelationId::from_raw(correlation_id),
            technique,
        }))
    }

    /// Record the outcome of a started run — the fact-and-time the blue team
    /// consumes.
    ///
    /// # Errors
    /// [`EmulationError::UnknownRun`] or [`EmulationError::NotStartable`] if the
    /// run was never started.
    pub fn finish(&mut self, run_id: &str, outcome: &RunOutcome) -> Result<(), EmulationError> {
        let now = self.clock.unix_millis();
        let (correlation_id, technique) = {
            let tracked = self
                .tracked
                .get(run_id)
                .ok_or_else(|| EmulationError::UnknownRun(run_id.to_string()))?;
            if tracked.state != RunState::Started {
                return Err(EmulationError::NotStartable(run_id.to_string()));
            }
            (tracked.correlation_id.clone(), tracked.technique.clone())
        };
        self.record(
            run_id,
            &correlation_id,
            technique.as_str(),
            RecordKind::Finished {
                status: outcome.status,
                detail: outcome.detail.clone(),
            },
            now,
        )?;
        if let Some(t) = self.tracked.get_mut(run_id) {
            t.state = RunState::Done;
        }
        Ok(())
    }

    /// Abort an admitted or started run without finishing it.
    ///
    /// # Errors
    /// [`EmulationError::UnknownRun`] if the run is not tracked.
    pub fn abort(&mut self, run_id: &str, note: &str) -> Result<(), EmulationError> {
        let now = self.clock.unix_millis();
        let (correlation_id, technique) = {
            let tracked = self
                .tracked
                .get(run_id)
                .ok_or_else(|| EmulationError::UnknownRun(run_id.to_string()))?;
            (tracked.correlation_id.clone(), tracked.technique.clone())
        };
        self.record(
            run_id,
            &correlation_id,
            technique.as_str(),
            RecordKind::Aborted {
                note: note.to_string(),
            },
            now,
        )?;
        if let Some(t) = self.tracked.get_mut(run_id) {
            t.state = RunState::Done;
        }
        Ok(())
    }

    /// Derive the blue-team detection feed from the journal: one event per run
    /// that started, with its correlation id, ATT&CK mapping, and timings.
    #[must_use]
    pub fn detection_events(&self) -> Vec<DetectionEvent> {
        let mut by_run: BTreeMap<String, DetectionEvent> = BTreeMap::new();
        for entry in self.journal.entries() {
            let rec = &entry.record;
            match &rec.kind {
                RecordKind::Started => {
                    let (mitre_id, mitre_name) = self.mitre_for(&rec.technique);
                    by_run.insert(
                        rec.run_id.clone(),
                        DetectionEvent {
                            run_id: rec.run_id.clone(),
                            correlation_id: rec.correlation_id.clone(),
                            technique: rec.technique.clone(),
                            mitre_id,
                            mitre_name,
                            started_at_ms: entry.at_ms,
                            finished_at_ms: None,
                            outcome: None,
                        },
                    );
                }
                RecordKind::Finished { status, .. } => {
                    if let Some(ev) = by_run.get_mut(&rec.run_id) {
                        ev.finished_at_ms = Some(entry.at_ms);
                        ev.outcome = Some(*status);
                    }
                }
                _ => {}
            }
        }
        by_run.into_values().collect()
    }

    fn mitre_for(&self, technique_id: &str) -> (String, String) {
        TechniqueId::new(technique_id)
            .ok()
            .and_then(|id| self.techniques.get(&id))
            .map_or_else(
                || (String::new(), String::new()),
                |t| (t.mitre.id.to_string(), t.mitre.name.to_string()),
            )
    }
}

/// Deterministic confirmation token. It proves a deliberate second step; it is
/// **not** a secret — a production deployment should issue an unpredictable
/// token and bind it to an operator identity.
fn confirm_token(run_id: &str, at_ms: u64, counter: u64) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(run_id.as_bytes());
    h.update(b":");
    h.update(at_ms.to_le_bytes());
    h.update(b":");
    h.update(counter.to_le_bytes());
    hex::encode(h.finalize())[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::journal::InMemoryJournal;
    use crate::model::{OutcomeStatus, Principal};
    use crate::policy::{LabAssertion, RateLimit};
    use adhammer_core::scope::{EngagementScope, ScopeTarget};

    fn scope() -> EngagementScope {
        EngagementScope::new(vec![ScopeTarget::Hostname {
            name: "dc01.lab.local".into(),
        }])
        .unwrap()
    }

    fn base_policy(confirm: bool) -> HarnessPolicy {
        HarnessPolicy::new(
            scope(),
            RateLimit::new(5, 3600).unwrap(),
            LabAssertion::lab("vm-set"),
            confirm,
        )
        .unwrap()
        .allow_any_window()
        .add_decoy(Principal::new("decoy-svc"))
        .forbid(Principal::new("krbtgt"))
        .require_decoy(TechniqueId::new("dcsync").unwrap())
    }

    fn harness(policy: HarnessPolicy, now: u64) -> Harness<InMemoryJournal, ManualClock> {
        Harness::new(policy, InMemoryJournal::new(), ManualClock::new(now))
    }

    fn kerberoast_req() -> RunRequest {
        RunRequest::new(
            TechniqueId::new("kerberoast").unwrap(),
            "dc01.lab.local",
            "op",
            "lab check",
        )
    }

    #[test]
    fn happy_path_no_confirmation() {
        let mut h = harness(base_policy(false), 1_000);
        let adm = h.submit(kerberoast_req()).unwrap();
        let ticket = match adm {
            Admission::Admitted(t) => t,
            other => panic!("expected admitted, got {other:?}"),
        };
        assert!(ticket
            .correlation_id
            .as_str()
            .starts_with("adh-emu-kerberoast-"));
        let run_id = ticket.run_id.as_str().to_string();
        assert!(matches!(h.start(&run_id).unwrap(), Gated::Admitted(_)));
        h.finish(
            &run_id,
            &RunOutcome::new(OutcomeStatus::CompletedNoResidue, "clean"),
        )
        .unwrap();
        h.journal().verify().unwrap();

        let events = h.detection_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].mitre_id, "T1558.003");
        assert_eq!(events[0].started_at_ms, 1_000);
        assert_eq!(events[0].finished_at_ms, Some(1_000));
        assert_eq!(events[0].outcome, Some(OutcomeStatus::CompletedNoResidue));
    }

    #[test]
    fn out_of_scope_is_denied() {
        let mut h = harness(base_policy(false), 1_000);
        let req = RunRequest::new(
            TechniqueId::new("kerberoast").unwrap(),
            "dc99.other.local",
            "op",
            "x",
        );
        match h.submit(req).unwrap() {
            Admission::Denied(d) => assert_eq!(d.reason, DenyReason::OutOfScope),
            other => panic!("expected denied, got {other:?}"),
        }
        h.journal().verify().unwrap();
    }

    #[test]
    fn forbidden_principal_is_denied() {
        let mut h = harness(base_policy(false), 1_000);
        let req = kerberoast_req().with_target(Principal::new("krbtgt"));
        match h.submit(req).unwrap() {
            Admission::Denied(d) => {
                assert_eq!(
                    d.reason,
                    DenyReason::ForbiddenObject {
                        principal: "krbtgt".into()
                    }
                );
            }
            other => panic!("expected denied, got {other:?}"),
        }
    }

    #[test]
    fn dcsync_requires_a_decoy_target() {
        let mut h = harness(base_policy(false), 1_000);
        // DCSync at a non-decoy principal, elevated so only the decoy gate bites.
        let req = RunRequest::new(
            TechniqueId::new("dcsync").unwrap(),
            "dc01.lab.local",
            "op",
            "x",
        )
        .with_target(Principal::new("real-admin"))
        .elevated();
        match h.submit(req).unwrap() {
            Admission::Denied(d) => assert!(matches!(d.reason, DenyReason::DecoyRequired { .. })),
            other => panic!("expected denied, got {other:?}"),
        }

        // Against the registered decoy it is admitted.
        let ok = RunRequest::new(
            TechniqueId::new("dcsync").unwrap(),
            "dc01.lab.local",
            "op",
            "x",
        )
        .with_target(Principal::new("decoy-svc"))
        .elevated();
        assert!(matches!(h.submit(ok).unwrap(), Admission::Admitted(_)));
    }

    #[test]
    fn elevated_technique_denied_when_read_only() {
        let mut h = harness(base_policy(false), 1_000);
        let req = RunRequest::new(
            TechniqueId::new("dcsync").unwrap(),
            "dc01.lab.local",
            "op",
            "x",
        )
        .with_target(Principal::new("decoy-svc")); // read-only (no .elevated())
        match h.submit(req).unwrap() {
            Admission::Denied(d) => {
                assert!(matches!(
                    d.reason,
                    DenyReason::ElevationNotAuthorized { .. }
                ));
            }
            other => panic!("expected denied, got {other:?}"),
        }
    }

    #[test]
    fn not_lab_denies_everything() {
        let policy = HarnessPolicy::new(
            scope(),
            RateLimit::new(5, 3600).unwrap(),
            LabAssertion::default(), // not asserted
            false,
        )
        .unwrap()
        .allow_any_window();
        let mut h = harness(policy, 1_000);
        match h.submit(kerberoast_req()).unwrap() {
            Admission::Denied(d) => assert_eq!(d.reason, DenyReason::NotLab),
            other => panic!("expected denied, got {other:?}"),
        }
    }

    #[test]
    fn empty_windows_fail_closed() {
        // base policy WITHOUT allow_any_window → no windows → outside window.
        let policy = HarnessPolicy::new(
            scope(),
            RateLimit::new(5, 3600).unwrap(),
            LabAssertion::lab("vm"),
            false,
        )
        .unwrap();
        let mut h = harness(policy, 1_000);
        match h.submit(kerberoast_req()).unwrap() {
            Admission::Denied(d) => assert_eq!(d.reason, DenyReason::OutsideWindow),
            other => panic!("expected denied, got {other:?}"),
        }
    }

    #[test]
    fn rate_limit_bites_after_cap() {
        let policy = HarnessPolicy::new(
            scope(),
            RateLimit::new(2, 3600).unwrap(),
            LabAssertion::lab("vm"),
            false,
        )
        .unwrap()
        .allow_any_window();
        let mut h = harness(policy, 1_000);
        assert!(matches!(
            h.submit(kerberoast_req()).unwrap(),
            Admission::Admitted(_)
        ));
        assert!(matches!(
            h.submit(kerberoast_req()).unwrap(),
            Admission::Admitted(_)
        ));
        match h.submit(kerberoast_req()).unwrap() {
            Admission::Denied(d) => assert!(matches!(d.reason, DenyReason::RateLimited { .. })),
            other => panic!("expected rate-limited, got {other:?}"),
        }
    }

    #[test]
    fn confirmation_flow_and_token_check() {
        let mut h = harness(base_policy(true), 1_000);
        let (run_id, token) = match h.submit(kerberoast_req()).unwrap() {
            Admission::NeedsConfirmation {
                run_id,
                confirm_token,
                ..
            } => (run_id.as_str().to_string(), confirm_token),
            other => panic!("expected needs-confirmation, got {other:?}"),
        };
        // Wrong token is rejected.
        assert!(matches!(
            h.confirm(&run_id, "deadbeef"),
            Err(EmulationError::BadConfirmation(_))
        ));
        // Correct token admits.
        assert!(matches!(
            h.confirm(&run_id, &token).unwrap(),
            Gated::Admitted(_)
        ));
        h.journal().verify().unwrap();
    }

    #[test]
    fn stop_switch_denies_at_submit_and_at_start() {
        let mut h = harness(base_policy(false), 1_000);
        // Admit one, then trip the switch before start.
        let ticket = match h.submit(kerberoast_req()).unwrap() {
            Admission::Admitted(t) => t,
            other => panic!("got {other:?}"),
        };
        let sw = h.stop_switch();
        sw.stop();
        let run_id = ticket.run_id.as_str().to_string();
        match h.start(&run_id).unwrap() {
            Gated::Denied(d) => assert_eq!(d.reason, DenyReason::Stopped),
            other => panic!("expected stopped, got {other:?}"),
        }
        // New submissions are denied while stopped.
        match h.submit(kerberoast_req()).unwrap() {
            Admission::Denied(d) => assert_eq!(d.reason, DenyReason::Stopped),
            other => panic!("expected stopped, got {other:?}"),
        }
        h.journal().verify().unwrap();
    }

    #[test]
    fn correlation_ids_are_unique() {
        let mut h = harness(base_policy(false), 1_000);
        let a = match h.submit(kerberoast_req()).unwrap() {
            Admission::Admitted(t) => t.correlation_id.as_str().to_string(),
            o => panic!("{o:?}"),
        };
        let b = match h.submit(kerberoast_req()).unwrap() {
            Admission::Admitted(t) => t.correlation_id.as_str().to_string(),
            o => panic!("{o:?}"),
        };
        assert_ne!(a, b);
    }
}
