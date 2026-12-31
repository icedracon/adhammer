//! Error and denial types.
//!
//! Two distinct outcomes are kept apart on purpose:
//!
//! - [`Denial`] — the policy said *no* to a run. This is an ordinary, expected
//!   result of the safety machinery working, carrying a [`DenyReason`].
//! - [`EmulationError`] — the caller misused the harness (unknown run, bad
//!   confirmation token) or the journal failed its integrity check.

use thiserror::Error;

/// Why a run was refused by the gate chain. Every variant is a safety control
/// doing its job, not a bug.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DenyReason {
    /// The target host/hostname is not inside the engagement scope (or is
    /// excluded by it).
    #[error("target is outside the engagement scope")]
    OutOfScope,
    /// The target principal is on the forbidden-objects list.
    #[error("target principal `{principal}` is on the forbidden-objects list")]
    ForbiddenObject { principal: String },
    /// The current time is not inside any approved window.
    #[error("not inside any approved run window")]
    OutsideWindow,
    /// The sliding-window rate limit is already saturated.
    #[error("rate limit reached ({max_runs} run(s) per {per_secs}s)")]
    RateLimited { max_runs: u32, per_secs: u64 },
    /// The stop button is tripped.
    #[error("the stop switch is engaged")]
    Stopped,
    /// The harness has no lab assertion, so no run is allowed anywhere.
    #[error("environment is not asserted as a lab")]
    NotLab,
    /// A decoy-only technique was aimed at something other than a registered
    /// decoy.
    #[error("technique `{technique}` may only target a registered decoy principal")]
    DecoyRequired { technique: String },
    /// The technique needs elevated rights but the request is read-only.
    #[error("technique `{technique}` needs elevation, but the request is read-only")]
    ElevationNotAuthorized { technique: String },
}

/// A refused run: the [`DenyReason`] plus the run id the harness assigned so the
/// refusal can be matched to its journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("run {run_id} denied: {reason}")]
pub struct Denial {
    pub reason: DenyReason,
    pub run_id: String,
}

/// Caller-side misuse or an integrity failure. Distinct from a [`Denial`], which
/// is the policy working as intended.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EmulationError {
    #[error("invalid technique id: {0}")]
    InvalidTechniqueId(String),
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error(transparent)]
    Scope(#[from] adhammer_core::scope::ScopeError),
    #[error("no such run: {0}")]
    UnknownRun(String),
    #[error("run {0} is not awaiting confirmation")]
    NotAwaitingConfirmation(String),
    #[error("run {0} is not in a startable/finishable state")]
    NotStartable(String),
    #[error("confirmation token does not match for run {0}")]
    BadConfirmation(String),
    #[error("journal integrity failure: {0}")]
    Journal(String),
}
