//! The policy an operator sets once and the harness enforces on every run.

use std::collections::BTreeSet;

use adhammer_core::scope::EngagementScope;
use serde::{Deserialize, Serialize};

use crate::error::EmulationError;
use crate::model::Principal;
use crate::technique::TechniqueId;

/// A half-open approved run window `[start_ms, end_ms)`, UTC milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub start_ms: u64,
    pub end_ms: u64,
}

impl TimeWindow {
    /// # Errors
    /// Returns [`EmulationError::InvalidPolicy`] unless `start_ms < end_ms`.
    pub fn new(start_ms: u64, end_ms: u64) -> Result<Self, EmulationError> {
        if start_ms >= end_ms {
            return Err(EmulationError::InvalidPolicy(format!(
                "window start {start_ms} must be before end {end_ms}"
            )));
        }
        Ok(Self { start_ms, end_ms })
    }

    #[must_use]
    pub fn contains(&self, t_ms: u64) -> bool {
        self.start_ms <= t_ms && t_ms < self.end_ms
    }
}

/// A sliding-window cap on admitted runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    pub max_runs: u32,
    pub per_secs: u64,
}

impl RateLimit {
    /// # Errors
    /// Returns [`EmulationError::InvalidPolicy`] if either field is zero.
    pub fn new(max_runs: u32, per_secs: u64) -> Result<Self, EmulationError> {
        if max_runs == 0 || per_secs == 0 {
            return Err(EmulationError::InvalidPolicy(
                "rate limit max_runs and per_secs must both be > 0".into(),
            ));
        }
        Ok(Self { max_runs, per_secs })
    }
}

/// The operator's attestation that this is a lab, not production. Without one,
/// the harness denies every run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabAssertion {
    pub asserted: bool,
    /// Free text naming the lab (recorded in the journal), e.g. a VM set or a
    /// university stand.
    #[serde(default)]
    pub environment: String,
}

impl LabAssertion {
    /// Assert a named lab environment.
    #[must_use]
    pub fn lab(environment: impl Into<String>) -> Self {
        Self {
            asserted: true,
            environment: environment.into(),
        }
    }
}

/// Everything the harness needs to decide whether a run may proceed.
///
/// Build with [`HarnessPolicy::new`] (which validates) or the fields directly
/// followed by [`HarnessPolicy::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessPolicy {
    /// Where runs are allowed to reach. Excludes win (see
    /// [`EngagementScope`]).
    pub scope: EngagementScope,
    /// Principals that must never be a run target.
    #[serde(default)]
    pub forbidden_principals: Vec<Principal>,
    /// Registered decoys. A decoy-only technique may target only these.
    #[serde(default)]
    pub decoys: Vec<Principal>,
    /// Approved run windows. Empty means **no run is allowed** (fail-closed);
    /// use [`HarnessPolicy::allow_any_window`] for a lab that wants no time
    /// restriction.
    #[serde(default)]
    pub windows: Vec<TimeWindow>,
    pub rate: RateLimit,
    /// Whether a run must be confirmed after it is admitted.
    pub require_confirmation: bool,
    pub lab: LabAssertion,
    /// Techniques that may act only on a registered decoy (e.g. `dcsync`).
    #[serde(default)]
    pub decoy_only: BTreeSet<TechniqueId>,
}

impl HarnessPolicy {
    /// Build a policy and validate it.
    ///
    /// # Errors
    /// Propagates scope validation and returns [`EmulationError::InvalidPolicy`]
    /// for a malformed window or rate.
    pub fn new(
        scope: EngagementScope,
        rate: RateLimit,
        lab: LabAssertion,
        require_confirmation: bool,
    ) -> Result<Self, EmulationError> {
        let policy = Self {
            scope,
            forbidden_principals: Vec::new(),
            decoys: Vec::new(),
            windows: Vec::new(),
            rate,
            require_confirmation,
            lab,
            decoy_only: BTreeSet::new(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Replace the window list with a single window covering all time. For a
    /// lab that wants no schedule restriction; the choice is still explicit and
    /// shows up in the policy.
    #[must_use]
    pub fn allow_any_window(mut self) -> Self {
        self.windows = vec![TimeWindow {
            start_ms: 0,
            end_ms: u64::MAX,
        }];
        self
    }

    #[must_use]
    pub fn forbid(mut self, principal: Principal) -> Self {
        self.forbidden_principals.push(principal);
        self
    }

    #[must_use]
    pub fn add_decoy(mut self, principal: Principal) -> Self {
        self.decoys.push(principal);
        self
    }

    #[must_use]
    pub fn add_window(mut self, window: TimeWindow) -> Self {
        self.windows.push(window);
        self
    }

    #[must_use]
    pub fn require_decoy(mut self, technique: TechniqueId) -> Self {
        self.decoy_only.insert(technique);
        self
    }

    /// # Errors
    /// Returns [`EmulationError`] for an invalid scope, window, or rate.
    pub fn validate(&self) -> Result<(), EmulationError> {
        self.scope.validate()?;
        for w in &self.windows {
            TimeWindow::new(w.start_ms, w.end_ms)?;
        }
        RateLimit::new(self.rate.max_runs, self.rate.per_secs)?;
        Ok(())
    }

    /// Whether `technique` must target a registered decoy.
    #[must_use]
    pub fn is_decoy_only(&self, technique: &TechniqueId) -> bool {
        self.decoy_only.contains(technique)
    }

    /// Whether `principal` is a registered decoy.
    #[must_use]
    pub fn is_decoy(&self, principal: &Principal) -> bool {
        self.decoys.iter().any(|d| d.matches(principal))
    }

    /// Whether `principal` is forbidden.
    #[must_use]
    pub fn is_forbidden(&self, principal: &Principal) -> bool {
        self.forbidden_principals
            .iter()
            .any(|f| f.matches(principal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adhammer_core::scope::ScopeTarget;

    fn lab_scope() -> EngagementScope {
        EngagementScope::new(vec![ScopeTarget::Hostname {
            name: "dc01.lab.local".into(),
        }])
        .unwrap()
    }

    #[test]
    fn window_rejects_inverted_range() {
        assert!(TimeWindow::new(10, 10).is_err());
        assert!(TimeWindow::new(10, 9).is_err());
        assert!(TimeWindow::new(9, 10).is_ok());
    }

    #[test]
    fn window_contains_is_half_open() {
        let w = TimeWindow::new(100, 200).unwrap();
        assert!(w.contains(100));
        assert!(w.contains(199));
        assert!(!w.contains(200));
        assert!(!w.contains(99));
    }

    #[test]
    fn rate_rejects_zero() {
        assert!(RateLimit::new(0, 60).is_err());
        assert!(RateLimit::new(3, 0).is_err());
        assert!(RateLimit::new(3, 60).is_ok());
    }

    #[test]
    fn policy_builders_compose() {
        let policy = HarnessPolicy::new(
            lab_scope(),
            RateLimit::new(2, 3600).unwrap(),
            LabAssertion::lab("vm-set"),
            true,
        )
        .unwrap()
        .allow_any_window()
        .add_decoy(Principal::new("decoy-svc"))
        .forbid(Principal::new("krbtgt"))
        .require_decoy(TechniqueId::new("dcsync").unwrap());

        assert!(policy.is_decoy(&Principal::new("DECOY-SVC")));
        assert!(policy.is_forbidden(&Principal::new("KRBTGT")));
        assert!(policy.is_decoy_only(&TechniqueId::new("dcsync").unwrap()));
        policy.validate().unwrap();
    }
}
