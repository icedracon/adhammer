//! Emulation techniques and their MITRE ATT&CK mapping.
//!
//! A [`Technique`] is a description, not an implementation — the harness uses it
//! to decide whether a run needs elevation and to stamp the ATT&CK id onto the
//! journal and the blue-team feed. The actual emulation lives outside this
//! crate.

use std::fmt;

use adhammer_core::finding::{mitre, Mitre};
use serde::{Deserialize, Serialize};

use crate::error::EmulationError;

/// Stable identifier for a technique, e.g. `kerberoast`, `dcsync`,
/// `esc1`, `delegation-rbcd`. Lowercase ASCII, digits, and hyphens.
#[derive(Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct TechniqueId(String);

impl TechniqueId {
    /// Validate and build a technique id.
    ///
    /// # Errors
    /// Returns [`EmulationError::InvalidTechniqueId`] when `value` is empty or
    /// contains anything but lowercase ASCII letters, digits, and hyphens.
    pub fn new(value: impl Into<String>) -> Result<Self, EmulationError> {
        let value = value.into();
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(EmulationError::InvalidTechniqueId(value));
        }
        Ok(Self(value))
    }

    /// Build an id from a known-good `&'static str`. For the in-crate catalog
    /// only; panics on a malformed literal, which would be a build-time bug.
    pub(crate) fn literal(value: &'static str) -> Self {
        Self::new(value).expect("catalog technique id must be valid")
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A described emulation technique.
#[derive(Clone, Debug, Serialize)]
pub struct Technique {
    pub id: TechniqueId,
    pub display: &'static str,
    pub mitre: Mitre,
    /// Whether the technique needs rights above read-only to run.
    pub requires_elevation: bool,
}

impl Technique {
    #[must_use]
    pub fn id(&self) -> &TechniqueId {
        &self.id
    }
}

/// ESC1 — enroll a client-auth certificate as another principal. ATT&CK groups
/// certificate theft/forge under T1649.
const ESC1_MITRE: Mitre = Mitre {
    id: "T1649",
    name: "Steal or Forge Authentication Certificates",
};

/// Resource-based constrained delegation abuse. ATT&CK has no RBCD-specific
/// technique; the closest is account manipulation (writing
/// `msDS-AllowedToActOnBehalfOfOtherIdentity`). Mapping is approximate.
const DELEGATION_MITRE: Mitre = Mitre {
    id: "T1098",
    name: "Account Manipulation",
};

/// The four v1 techniques. The pilot promises only the first two
/// ([`kerberoast`] and [`dcsync`]); [`esc1`] and [`delegation_rbcd`] exist in
/// the engine but are not part of the March pilot's claims.
pub mod catalog {
    use super::{Technique, TechniqueId, DELEGATION_MITRE, ESC1_MITRE};
    use adhammer_core::finding::mitre;

    /// Kerberoasting. Must exercise the AES path: 2026-patched DCs no longer
    /// issue RC4 service tickets by default.
    #[must_use]
    pub fn kerberoast() -> Technique {
        Technique {
            id: TechniqueId::literal("kerberoast"),
            display: "Kerberoasting (AES-capable)",
            mitre: mitre::KERBEROASTING,
            requires_elevation: false,
        }
    }

    /// DCSync. Replication rights are effectively Tier-0, so the harness marks
    /// this decoy-only and elevation-bearing; the engagement requests
    /// replication for a decoy account from an agent off the DC.
    #[must_use]
    pub fn dcsync() -> Technique {
        Technique {
            id: TechniqueId::literal("dcsync"),
            display: "DCSync (decoy account only)",
            mitre: mitre::DCSYNC,
            requires_elevation: true,
        }
    }

    /// AD CS ESC1. Post-pilot in the engagement plan.
    #[must_use]
    pub fn esc1() -> Technique {
        Technique {
            id: TechniqueId::literal("esc1"),
            display: "AD CS ESC1",
            mitre: ESC1_MITRE,
            requires_elevation: false,
        }
    }

    /// Resource-based constrained delegation abuse. Post-pilot in the plan.
    #[must_use]
    pub fn delegation_rbcd() -> Technique {
        Technique {
            id: TechniqueId::literal("delegation-rbcd"),
            display: "Delegation abuse (RBCD)",
            mitre: DELEGATION_MITRE,
            requires_elevation: true,
        }
    }

    /// Every catalogued technique, in a stable order.
    #[must_use]
    pub fn all() -> Vec<Technique> {
        vec![kerberoast(), dcsync(), esc1(), delegation_rbcd()]
    }
}

/// The MITRE mapping used by [`catalog::kerberoast`], re-exported so callers do
/// not need to reach into `adhammer_core`.
#[must_use]
pub fn kerberoast_mitre() -> Mitre {
    mitre::KERBEROASTING
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_ids() {
        assert!(TechniqueId::new("delegation-rbcd").is_ok());
        assert!(TechniqueId::new("esc1").is_ok());
        assert!(TechniqueId::new("Kerberoast").is_err());
        assert!(TechniqueId::new("dc_sync").is_err());
        assert!(TechniqueId::new("").is_err());
    }

    #[test]
    fn catalog_ids_are_valid_and_unique() {
        let all = catalog::all();
        let mut ids: Vec<String> = all.iter().map(|t| t.id.as_str().to_string()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all.len(), "catalog ids must be unique");
    }

    #[test]
    fn dcsync_is_elevated_kerberoast_is_not() {
        assert!(catalog::dcsync().requires_elevation);
        assert!(!catalog::kerberoast().requires_elevation);
    }

    #[test]
    fn mitre_ids_are_set() {
        assert_eq!(catalog::kerberoast().mitre.id, "T1558.003");
        assert_eq!(catalog::dcsync().mitre.id, "T1003.006");
        assert_eq!(catalog::esc1().mitre.id, "T1649");
    }
}
