//! ADhammer — a defensive, one-shot Active Directory audit (CLI).
//!
//! The `adhammer` executable is the command-line entry point; see the
//! [README](https://github.com/icedracon/adhammer) and
//! <https://adhammer.dev/guide.html> for usage.
//!
//! This library target exists so <https://docs.rs/adhammer> has a landing page:
//! through 1.6.x the crate was binary-only and its docs.rs build produced
//! nothing. The reusable, documented library surface lives in the workspace
//! crates, re-exported here:
//!
//! - [`core`] — findings, evidence, snapshot, redaction ([`adhammer_core`])
//! - [`checks`] — the passive audit catalogue ([`adhammer_checks`])
//! - [`graph`] — the control-path graph ([`adhammer_graph`])
//! - [`collector`] — the read-only LDAP / AD collector ([`adhammer_collector`])

pub use adhammer_checks as checks;
pub use adhammer_collector as collector;
pub use adhammer_core as core;
pub use adhammer_graph as graph;
