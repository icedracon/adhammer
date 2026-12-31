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

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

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

/// Build a sealed, chained entry from a record and the current head. Shared by
/// every [`Journal`] implementation so the chain format is defined once.
fn build_entry(
    seq: u64,
    at_ms: u64,
    prev_hash: &str,
    record: JournalRecord,
    signer: &dyn Signer,
) -> Result<JournalEntry, EmulationError> {
    let entry_hash = compute_hash(seq, at_ms, prev_hash, &record)?;
    let seal = signer.seal(&entry_hash);
    Ok(JournalEntry {
        seq,
        at_ms,
        prev_hash: prev_hash.to_string(),
        record,
        entry_hash,
        seal,
    })
}

/// Re-walk `entries` and check every seq, link, content hash, and seal, then
/// confirm the chain ends at `head`. Shared by every [`Journal`]
/// implementation.
fn verify_chain(
    entries: &[JournalEntry],
    head: &str,
    signer: &dyn Signer,
) -> Result<(), EmulationError> {
    let mut prev = genesis_hash();
    for (i, entry) in entries.iter().enumerate() {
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
        if signer.seal(&entry.entry_hash) != entry.seal {
            return Err(EmulationError::Journal(format!(
                "entry {i}: seal does not verify"
            )));
        }
        prev = entry.entry_hash.clone();
    }
    if prev != head {
        return Err(EmulationError::Journal(
            "head hash does not match the last entry".into(),
        ));
    }
    Ok(())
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
        let entry = build_entry(seq, at_ms, &self.head, record, &*self.signer)?;
        self.head = entry.entry_hash.clone();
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
        verify_chain(&self.entries, &self.head, &*self.signer)
    }
}

/// Durable, append-only journal backed by a JSON-lines file — one entry per
/// line. This is the receipt an auditor actually holds: it survives the
/// process, and [`FileJournal::open`] refuses to open a file whose chain does
/// not verify (fail-closed), so a tampered log is caught at load, not ignored.
///
/// Each [`Journal::append`] writes one line and `sync_all`s it to disk before
/// returning, so a crash cannot lose an acknowledged entry.
pub struct FileJournal {
    path: PathBuf,
    entries: Vec<JournalEntry>,
    head: String,
    signer: Box<dyn Signer>,
}

impl FileJournal {
    /// Open (or create) a journal at `path`, sealing with [`NoSigner`].
    ///
    /// # Errors
    /// Returns [`EmulationError::Journal`] on an I/O error, a malformed line,
    /// or a chain that fails verification.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmulationError> {
        Self::open_with_signer(path, Box::new(NoSigner))
    }

    /// Open (or create) a journal at `path`, sealing every entry with `signer`.
    /// On an existing file the chain is verified against `signer` before the
    /// handle is returned.
    ///
    /// # Errors
    /// Returns [`EmulationError::Journal`] on an I/O error, a malformed line,
    /// or a chain that fails verification under `signer`.
    pub fn open_with_signer(
        path: impl AsRef<Path>,
        signer: Box<dyn Signer>,
    ) -> Result<Self, EmulationError> {
        let path = path.as_ref().to_path_buf();
        let entries = if path.exists() {
            load_entries(&path)?
        } else {
            Vec::new()
        };
        let head = entries
            .last()
            .map_or_else(genesis_hash, |e| e.entry_hash.clone());
        // Fail-closed: never hand back a handle to a log that does not verify.
        verify_chain(&entries, &head, &*signer)?;
        Ok(Self {
            path,
            entries,
            head,
            signer,
        })
    }

    /// The backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The id of the signer in use (`"none"` for [`NoSigner`]).
    #[must_use]
    pub fn signer_id(&self) -> &str {
        self.signer.id()
    }
}

fn load_entries(path: &Path) -> Result<Vec<JournalEntry>, EmulationError> {
    let file = File::open(path)
        .map_err(|e| EmulationError::Journal(format!("cannot open {}: {e}", path.display())))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for (lineno, line) in reader.lines().enumerate() {
        let line =
            line.map_err(|e| EmulationError::Journal(format!("read error at line {lineno}: {e}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: JournalEntry = serde_json::from_str(&line).map_err(|e| {
            EmulationError::Journal(format!("malformed entry at line {lineno}: {e}"))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

impl Journal for FileJournal {
    fn append(
        &mut self,
        record: JournalRecord,
        at_ms: u64,
    ) -> Result<JournalEntry, EmulationError> {
        let seq = self.entries.len() as u64;
        let entry = build_entry(seq, at_ms, &self.head, record, &*self.signer)?;
        let line = serde_json::to_string(&entry)
            .map_err(|e| EmulationError::Journal(format!("cannot serialize entry: {e}")))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                EmulationError::Journal(format!("cannot open {}: {e}", self.path.display()))
            })?;
        writeln!(file, "{line}")
            .map_err(|e| EmulationError::Journal(format!("cannot write entry: {e}")))?;
        file.sync_all()
            .map_err(|e| EmulationError::Journal(format!("cannot flush entry: {e}")))?;
        self.head = entry.entry_hash.clone();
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
        verify_chain(&self.entries, &self.head, &*self.signer)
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

    // --- FileJournal ---

    use std::sync::atomic::{AtomicU64, Ordering};

    /// A temp path that deletes itself on drop.
    struct TempPath(PathBuf);
    impl TempPath {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let name = format!("adh-emu-{}-{tag}-{n}.jsonl", std::process::id());
            Self(std::env::temp_dir().join(name))
        }
    }
    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn file_journal_persists_and_reopens() {
        let tp = TempPath::new("persist");
        {
            let mut j = FileJournal::open(&tp.0).unwrap();
            j.append(record(RecordKind::Admitted), 10).unwrap();
            j.append(record(RecordKind::Started), 11).unwrap();
            j.append(
                record(RecordKind::Finished {
                    status: OutcomeStatus::Completed,
                    detail: "ok".into(),
                }),
                12,
            )
            .unwrap();
            j.verify().unwrap();
        }
        // Reopen a fresh handle: entries load from disk and the chain verifies.
        let reopened = FileJournal::open(&tp.0).unwrap();
        assert_eq!(reopened.entries().len(), 3);
        reopened.verify().unwrap();
        assert_eq!(reopened.head_hash(), reopened.entries()[2].entry_hash);
    }

    #[test]
    fn file_journal_rejects_on_disk_tamper_at_open() {
        let tp = TempPath::new("tamper");
        {
            let mut j = FileJournal::open(&tp.0).unwrap();
            j.append(record(RecordKind::Admitted), 10).unwrap();
            j.append(record(RecordKind::Stopped), 11).unwrap();
        }
        // Edit the persisted content of the first entry without re-hashing.
        let raw = std::fs::read_to_string(&tp.0).unwrap();
        let tampered = raw.replacen("kerberoast", "dcsync", 1);
        assert_ne!(raw, tampered, "test setup: expected a replacement");
        std::fs::write(&tp.0, tampered).unwrap();
        // Fail-closed: opening a tampered log errors rather than loading it.
        assert!(matches!(
            FileJournal::open(&tp.0),
            Err(EmulationError::Journal(_))
        ));
    }

    #[cfg(feature = "hmac-seal")]
    #[test]
    fn file_journal_sealed_log_fails_under_wrong_key() {
        let tp = TempPath::new("sealed");
        {
            let mut j = FileJournal::open_with_signer(
                &tp.0,
                Box::new(HmacSigner::new("k1", b"secret".to_vec())),
            )
            .unwrap();
            j.append(record(RecordKind::Admitted), 10).unwrap();
            j.verify().unwrap();
        }
        // Right key reopens cleanly.
        assert!(FileJournal::open_with_signer(
            &tp.0,
            Box::new(HmacSigner::new("k1", b"secret".to_vec()))
        )
        .is_ok());
        // Wrong key is rejected at open.
        assert!(matches!(
            FileJournal::open_with_signer(
                &tp.0,
                Box::new(HmacSigner::new("k1", b"other".to_vec()))
            ),
            Err(EmulationError::Journal(_))
        ));
    }
}
