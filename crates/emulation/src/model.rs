//! Request and result types for a single emulation run.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::technique::TechniqueId;

/// An AD principal referenced by a run: the thing a technique acts on (the
/// decoy account a DCSync pulls, the account whose SPN is roasted, …). Matched
/// case-insensitively on `sam`, or exactly on `sid` when both carry one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// sAMAccountName.
    pub sam: String,
    /// Optional security identifier, in string form (e.g. `S-1-5-21-…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

impl Principal {
    #[must_use]
    pub fn new(sam: impl Into<String>) -> Self {
        Self {
            sam: sam.into(),
            sid: None,
        }
    }

    #[must_use]
    pub fn with_sid(mut self, sid: impl Into<String>) -> Self {
        self.sid = Some(sid.into());
        self
    }

    /// Whether this refers to the same principal as `other`. A SID match is
    /// authoritative; otherwise fall back to a case-insensitive name match.
    #[must_use]
    pub fn matches(&self, other: &Principal) -> bool {
        if let (Some(a), Some(b)) = (&self.sid, &other.sid) {
            return a.eq_ignore_ascii_case(b);
        }
        self.sam.eq_ignore_ascii_case(&other.sam)
    }
}

/// The rights a run asks for. Read-only is the default everywhere; a technique
/// that needs more must say so explicitly, and only after confirmation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Elevation {
    #[default]
    ReadOnly,
    /// Rights raised for the duration of this one run. The journal brackets the
    /// window with `Started` … `Finished`; revoking the grant afterwards is the
    /// executor's responsibility.
    ElevatedForRun,
}

/// A request to emulate one technique against one target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    pub technique: TechniqueId,
    /// Target host IP, when known. At least one of `host` / `hostname` must be
    /// set for the scope gate to pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The principal the technique acts on, when it has one. Required for a
    /// decoy-only technique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_principal: Option<Principal>,
    #[serde(default)]
    pub elevation: Elevation,
    /// Who asked for the run (recorded in the journal).
    pub operator: String,
    /// Why (recorded in the journal).
    pub reason: String,
}

impl RunRequest {
    /// A minimal request: technique, a hostname target, and who/why.
    #[must_use]
    pub fn new(
        technique: TechniqueId,
        hostname: impl Into<String>,
        operator: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            technique,
            host: None,
            hostname: Some(hostname.into()),
            target_principal: None,
            elevation: Elevation::ReadOnly,
            operator: operator.into(),
            reason: reason.into(),
        }
    }

    #[must_use]
    pub fn with_host(mut self, host: IpAddr) -> Self {
        self.host = Some(host);
        self
    }

    #[must_use]
    pub fn with_target(mut self, principal: Principal) -> Self {
        self.target_principal = Some(principal);
        self
    }

    #[must_use]
    pub fn elevated(mut self) -> Self {
        self.elevation = Elevation::ElevatedForRun;
        self
    }
}

/// Harness-assigned run identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(String);

impl RunId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn from_raw(value: String) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for RunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A unique marker the harness mints for each run, meant to be embedded in the
/// emulation itself (an odd SPN suffix, a decoy SID, a field in the replication
/// request where controllable) so the blue team can match a SIEM alert to this
/// exact run instead of guessing.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorrelationId(String);

impl CorrelationId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn from_raw(value: String) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How a run ended, reported by the executor to the harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeStatus {
    /// The emulation ran to completion.
    Completed,
    /// The emulation started but failed partway.
    Failed,
    /// The emulation ran and the executor verified the domain was left
    /// unchanged (no persistent artifact / backdoor).
    CompletedNoResidue,
}

/// The result an executor hands back after a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub status: OutcomeStatus,
    #[serde(default)]
    pub detail: String,
}

impl RunOutcome {
    #[must_use]
    pub fn new(status: OutcomeStatus, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }
}

/// What the blue team consumes to score detection coverage: one record per
/// finished run, with the correlation id and the start/finish timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionEvent {
    pub run_id: String,
    pub correlation_id: String,
    pub technique: String,
    pub mitre_id: String,
    pub mitre_name: String,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OutcomeStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_matches_by_sid_then_name() {
        let a = Principal::new("Decoy-Svc").with_sid("S-1-5-21-1-2-3-1104");
        let b = Principal::new("decoy-svc").with_sid("s-1-5-21-1-2-3-1104");
        assert!(a.matches(&b));

        let c = Principal::new("Decoy-Svc").with_sid("S-1-5-21-1-2-3-9999");
        // SIDs present and different → no match even though names match.
        assert!(!a.matches(&c));

        // No SIDs → case-insensitive name match.
        let d = Principal::new("DECOY-SVC");
        let e = Principal::new("decoy-svc");
        assert!(d.matches(&e));
    }

    #[test]
    fn elevation_defaults_to_read_only() {
        assert_eq!(Elevation::default(), Elevation::ReadOnly);
    }
}
