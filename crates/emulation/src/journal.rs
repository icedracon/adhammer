//! The immutable run journal: an append-only, hash-chained, optionally
//! HMAC-sealed record of every decision and run.
//!
//! Each entry carries the hash of the one before it (`prev_hash`) and its own
//! hash over `(seq, at_ms, prev_hash, record)`. Removing, reordering, or editing
//! any entry breaks the chain, which [`Journal::verify`] detects. The chain
//! alone makes the log tamper-*evident*; a [`Signer`] (see the `hmac-seal`
//! feature) adds a keyed seal so an attacker who can rewrite the store but not
//! the key cannot forge a consistent chain.
//!
//! This is the same evidence artifact the engagement promises ("неизменяемый
//! журнал") and the receipt a security review reads — one subsystem, one source
//! of truth.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::EmulationError;
use crate::model::{Elevation, OutcomeStatus};

/// The all-zero genesis hash the first entry chains onto.
fn genesis_hash() -> String {
    "0".repeat(64)
}

/// What one journal entry records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RecordKind {
    /// A run was requested (before gating).
    Submitted {
        operator: String,
        reason: String,
        elevation: Elevation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// One gate's verdict.
    Gate {
        gate: String,
        allowed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The run was refused; `reason` is the first failing gate's reason.
    Denied { reason: String },
    /// Gates passed but confirmation is required before admission.
    AwaitingConfirmation,
    /// The run is admitted (gates passed, confirmed if required).
    Admitted,
    /// The executor is about to run; any elevation window opens here.
    Started,
    /// The run finished; this is the fact-and-time the blue team consumes.
    Finished {
        status: OutcomeStatus,
        #[serde(default)]
        detail: String,
    },
    /// The run was aborted before or during execution.
    Aborted {
        #[serde(default)]
        note: String,
    },
    /// The stop switch fired against this run.
    Stopped,
}

/// The semantic content the harness appends; the journal stamps the rest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub run_id: String,
    pub correlation_id: String,
    pub technique: String,
    pub kind: RecordKind,
}

/// A sealed, chained entry. Append-only: there is no API to mutate or remove
/// one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub at_ms: u64,
    pub prev_hash: String,
    pub record: JournalRecord,
    pub entry_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
}

fn compute_hash(
    seq: u64,
    at_ms: u64,
    prev_hash: &str,
    record: &JournalRecord,
) -> Result<String, EmulationError> {
    let body = serde_json::to_string(record)
        .map_err(|e| EmulationError::Journal(format!("record not serializable: {e}")))?;
    let mut h = Sha256::new();
    h.update(seq.to_le_bytes());
    h.update(at_ms.to_le_bytes());
    h.update(prev_hash.as_bytes());
    // Length-prefix the body so the concatenation is unambiguous.
    h.update((body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    Ok(hex::encode(h.finalize()))
}

/// A seal over an entry's chain hash. Lets a verifier prove entries were written
/// by a holder of the key.
pub trait Signer: Send + Sync {
    /// Stable identifier of the keying material (never the key itself).
    fn id(&self) -> &str;
    /// Seal `entry_hash`, or `None` if this signer does not seal.
    fn seal(&self, entry_hash: &str) -> Option<String>;
}

/// The default: no seal. The chain hash alone carries tamper-evidence.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSigner;

impl Signer for NoSigner {
    fn id(&self) -> &str {
        "none"
    }
    fn seal(&self, _entry_hash: &str) -> Option<String> {
        None
    }
}

/// HMAC-SHA256 seal over each entry's chain hash.
#[cfg(feature = "hmac-seal")]
pub struct HmacSigner {
    id: String,
    key: Vec<u8>,
}

#[cfg(feature = "hmac-seal")]
impl std::fmt::Debug for HmacSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacSigner")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

#[cfg(feature = "hmac-seal")]
impl HmacSigner {
    #[must_use]
    pub fn new(id: impl Into<String>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            key: key.into(),
        }
    }
}

#[cfg(feature = "hmac-seal")]
impl Signer for HmacSigner {
    fn id(&self) -> &str {
        &self.id
    }
    fn seal(&self, entry_hash: &str) -> Option<String> {
        use hmac::{Hmac, Mac};
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key)
            .expect("HMAC accepts a key of any length");
        mac.update(entry_hash.as_bytes());
        Some(hex::encode(mac.finalize().into_bytes()))
    }
}

/// Append-only hash-chained log.
pub trait Journal {
    /// Append `record`, stamped at `at_ms`. Returns the sealed, chained entry.
    ///
    /// # Errors
    /// Returns [`EmulationError::Journal`] if the record cannot be hashed.
    fn append(&mut self, record: JournalRecord, at_ms: u64)
        -> Result<JournalEntry, EmulationError>;
    /// Every entry, oldest first.
    fn entries(&self) -> &[JournalEntry];
    /// The current head hash (genesis when empty).
    fn head_hash(&self) -> &str;
    /// Re-walk the chain and check every link, hash, and seal.
    ///
    /// # Errors
    /// Returns [`EmulationError::Journal`] naming the first broken entry.
    fn verify(&self) -> Result<(), EmulationError>;
}

/// In-memory journal. The reference implementation; a file- or
/// append-only-store-backed journal implements the same trait.
pub struct InMemoryJournal {
    entries: Vec<JournalEntry>,
    head: String,
    signer: Box<dyn Signer>,
}

impl Default for InMemoryJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryJournal {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            head: genesis_hash(),
            signer: Box::new(NoSigner),
        }
    }

    /// Build a journal that seals every entry with `signer`.
    #[must_use]
    pub fn with_signer(signer: Box<dyn Signer>) -> Self {
        Self {
            entries: Vec::new(),
            head: genesis_hash(),
            signer,
        }
    }

    /// The id of the signer in use (`"none"` for [`NoSigner`]).
    #[must_use]
    pub fn signer_id(&self) -> &str {
        self.signer.id()
    }

    /// Serialize the whole chain to pretty JSON — the receipt file a review
    /// reads.
    ///
    /// # Errors
    /// Returns [`EmulationError::Journal`] if serialization fails.
    pub fn to_json(&self) -> Result<String, EmulationError> {
        serde_json::to_string_pretty(&self.entries)
            .map_err(|e| EmulationError::Journal(format!("cannot serialize journal: {e}")))
    }
}

impl Journal for InMemoryJournal {
    fn append(
        &mut self,
        record: JournalRecord,
        at_ms: u64,
    ) -> Result<JournalEntry, EmulationError> {
        let seq = self.entries.len() as u64;
        let entry_hash = compute_hash(seq, at_ms, &self.head, &record)?;
        let seal = self.signer.seal(&entry_hash);
        let entry = JournalEntry {
            seq,
            at_ms,
            prev_hash: self.head.clone(),
            record,
            entry_hash: entry_hash.clone(),
            seal,
        };
        self.head = entry_hash;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    fn head_hash(&self) -> &str {
        &self.head
    }

    fn verify(&self) -> Result<(), EmulationError> {
        let mut prev = genesis_hash();
        for (i, entry) in self.entries.iter().enumerate() {
            let i = i as u64;
            if entry.seq != i {
                return Err(EmulationError::Journal(format!(
                    "entry {i}: seq is {}, expected {i}",
                    entry.seq
                )));
            }
            if entry.prev_hash != prev {
                return Err(EmulationError::Journal(format!(
                    "entry {i}: prev_hash does not match the chain"
                )));
            }
            let recomputed = compute_hash(entry.seq, entry.at_ms, &entry.prev_hash, &entry.record)?;
            if recomputed != entry.entry_hash {
                return Err(EmulationError::Journal(format!(
                    "entry {i}: content hash does not match (tampered)"
                )));
            }
            if self.signer.seal(&entry.entry_hash) != entry.seal {
                return Err(EmulationError::Journal(format!(
                    "entry {i}: seal does not verify"
                )));
            }
            prev = entry.entry_hash.clone();
        }
        if prev != self.head {
            return Err(EmulationError::Journal(
                "head hash does not match the last entry".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: RecordKind) -> JournalRecord {
        JournalRecord {
            run_id: "run-1".into(),
            correlation_id: "adh-emu-1".into(),
            technique: "kerberoast".into(),
            kind,
        }
    }

    #[test]
    fn chain_verifies_after_appends() {
        let mut j = InMemoryJournal::new();
        j.append(
            record(RecordKind::Submitted {
                operator: "op".into(),
                reason: "lab".into(),
                elevation: Elevation::ReadOnly,
                target: None,
            }),
            10,
        )
        .unwrap();
        j.append(record(RecordKind::Admitted), 11).unwrap();
        j.append(
            record(RecordKind::Finished {
                status: OutcomeStatus::Completed,
                detail: "ok".into(),
            }),
            12,
        )
        .unwrap();
        assert_eq!(j.entries().len(), 3);
        j.verify().unwrap();
    }

    #[test]
    fn tampering_with_content_is_detected() {
        let mut j = InMemoryJournal::new();
        j.append(record(RecordKind::Admitted), 10).unwrap();
        j.append(record(RecordKind::Stopped), 11).unwrap();
        // Rewrite an entry's content without re-hashing.
        j.entries[0].record.technique = "dcsync".into();
        let err = j.verify().unwrap_err();
        assert!(matches!(err, EmulationError::Journal(_)));
    }

    #[test]
    fn reordering_is_detected() {
        let mut j = InMemoryJournal::new();
        j.append(record(RecordKind::Admitted), 10).unwrap();
        j.append(record(RecordKind::Stopped), 11).unwrap();
        j.entries.swap(0, 1);
        assert!(j.verify().is_err());
    }

    #[test]
    fn json_round_trips() {
        let mut j = InMemoryJournal::new();
        j.append(record(RecordKind::Admitted), 10).unwrap();
        let json = j.to_json().unwrap();
        let back: Vec<JournalEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, j.entries());
    }

    #[cfg(feature = "hmac-seal")]
    #[test]
    fn hmac_seal_detects_tamper_and_wrong_key() {
        let mut j =
            InMemoryJournal::with_signer(Box::new(HmacSigner::new("k1", b"secret".to_vec())));
        j.append(record(RecordKind::Admitted), 10).unwrap();
        j.verify().unwrap();
        assert!(j.entries()[0].seal.is_some());

        // Verifying the same chain under a different key fails.
        let wrong = InMemoryJournal {
            entries: j.entries().to_vec(),
            head: j.head_hash().to_string(),
            signer: Box::new(HmacSigner::new("k1", b"other".to_vec())),
        };
        assert!(wrong.verify().is_err());
    }
}
