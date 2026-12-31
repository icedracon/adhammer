//! Emulation safety harness for authorized, lab-only Active Directory attack
//! emulation.
//!
//! This crate is the **safety and evidence layer**. It does **not** run any
//! attack itself and pulls in no network stack. Its one job is to stand between
//! an operator (or an orchestrator) and the code that actually emulates a
//! technique, and to decide — fail-closed — whether a single run may proceed,
//! then record what happened in a tamper-evident log.
//!
//! The split is deliberate: the dangerous code (Kerberoasting, DCSync, AD CS,
//! delegation) already exists elsewhere in ADhammer and is tested there. Keeping
//! the guardrails in their own `forbid(unsafe_code)` crate, with no transport
//! dependency, means the thing a client's security review reads first is small,
//! auditable, and cannot reach the network on its own.
//!
//! # The six safety controls
//!
//! Every control the engagement contract promises maps to one gate or to the
//! journal:
//!
//! 1. **Schedule / agreed windows** — [`policy::TimeWindow`]; a run outside every
//!    approved window is denied.
//! 2. **Rate limiting** — [`policy::RateLimit`]; a sliding window caps admitted
//!    runs.
//! 3. **Confirm before run** — [`Harness::submit`] admits nothing on its own when
//!    `require_confirmation` is set; it returns a token that [`Harness::confirm`]
//!    must echo back.
//! 4. **Forbidden-objects list** — [`policy::HarnessPolicy::forbidden_principals`];
//!    a run whose target is a forbidden principal is denied.
//! 5. **Stop button** — [`StopSwitch`]; once tripped, no further run is admitted,
//!    confirmed, or started.
//! 6. **Immutable journal** — [`journal`]; an append-only SHA-256 hash chain,
//!    optionally HMAC-sealed, that [`journal::Journal::verify`] re-walks.
//!
//! On top of those, three cross-cutting rules from the engagement contract:
//!
//! - **Lab only** — the operator must assert the environment is a lab
//!   ([`policy::LabAssertion`]); an unasserted harness denies every run.
//! - **Read-only by default** — a technique that needs elevated rights is denied
//!   unless the request explicitly carries [`model::Elevation::ElevatedForRun`],
//!   and the journal brackets the elevation window (`Started` … `Finished`).
//! - **Decoy-only targets** — a technique in [`policy::HarnessPolicy::decoy_only`]
//!   (e.g. DCSync) may only act on a registered decoy principal.
//!
//! # What the harness cannot do
//!
//! The harness does not own the network connection the executor opens, so it
//! cannot *kill an in-flight* operation. [`StopSwitch`] refuses to admit,
//! confirm, continue, or start anything once tripped, and the executor is
//! expected to poll it; the journal records the stop. This limit is deliberate
//! and documented rather than hidden behind a promise the layer cannot keep.
//!
//! # Feeding the blue team
//!
//! Each finished run yields a [`model::DetectionEvent`] — technique, MITRE
//! ATT&CK id, the embeddable [`model::CorrelationId`], and start/finish
//! timestamps — which is the input a detection-coverage score consumes to answer
//! "did the SOC alert fire for *this* run, and in time?".

#![forbid(unsafe_code)]

pub mod clock;
pub mod error;
pub mod harness;
pub mod journal;
pub mod model;
pub mod policy;
pub mod technique;

pub use clock::{Clock, ManualClock, SystemClock};
pub use error::{Denial, DenyReason, EmulationError};
pub use harness::{Admission, Gated, Harness, RunTicket, StopSwitch};
pub use journal::{FileJournal, InMemoryJournal, Journal, JournalEntry, RecordKind};
pub use model::{
    CorrelationId, DetectionEvent, Elevation, OutcomeStatus, Principal, RunId, RunOutcome,
    RunRequest,
};
pub use policy::{HarnessPolicy, LabAssertion, RateLimit, TimeWindow};
pub use technique::{Technique, TechniqueId};
