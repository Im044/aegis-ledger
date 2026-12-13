//! SHA-256 hash-chained decision ledger writer, independent integrity verifier, and deterministic replay engine.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::error::AegisError;
use crate::fusion::correlate_alerts;
use crate::skills::{load_skills_dir, match_skills};
use crate::triage::triage_offline;
use crate::types::{
    CorrelatedIncident, DecisionBundle, IncidentId, LedgerEntry, LedgerStatus, MatchedSkill,
    NormalizedAlert, ReplayReport, Sha256Digest, StepKind, TriageDecision, TriageMode,
};

/// Header fields hashed together with `payload` to seal a [`LedgerEntry`].
#[derive(Debug, Serialize)]
pub struct EntryHeader<'a> {
    /// Zero-based sequence number.
    pub seq: u64,
    /// UTC timestamp recorded for the entry.
    pub timestamp: &'a DateTime<Utc>,
    /// Pipeline step identifier.
    pub step: StepKind,
    /// Digest of the preceding ledger entry.
    pub prev_hash: &'a Sha256Digest,
    /// Digest of the canonical step payload.
    pub payload_hash: &'a Sha256Digest,
}

#[derive(Serialize)]
struct EntryPreimage<'a> {
    seq: u64,
    timestamp: &'a DateTime<Utc>,
    step: StepKind,
    prev_hash: &'a Sha256Digest,
    payload_hash: &'a Sha256Digest,
    payload: &'a Value,
}

/// Computes the canonical SHA-256 entry hash for a ledger entry.
///
/// # Errors
/// Returns [`AegisError::Parse`] if canonical serialization fails.
pub fn compute_entry_hash(
    header: &EntryHeader<'_>,
    payload: &Value,
) -> Result<Sha256Digest, AegisError> {
    let preimage = EntryPreimage {
        seq: header.seq,
        timestamp: header.timestamp,
        step: header.step,
        prev_hash: header.prev_hash,
        payload_hash: header.payload_hash,
        payload,
    };
    Sha256Digest::from_json(&preimage)
}

/// Canonical JSON payload for the [`StepKind::Ingest`] ledger step.
///
/// # Errors
/// Returns [`AegisError::Parse`] if serialization fails.
pub fn ingest_step_payload(
    input_digest: &Sha256Digest,
    alerts: &[NormalizedAlert],
) -> Result<Value, AegisError> {
    serde_json::to_value(serde_json::json!({
        "input_digest": input_digest,
        "alert_count": alerts.len(),
        "alert_ids": alerts.iter().map(|a| &a.id).collect::<Vec<_>>(),
    }))
    .map_err(|err| AegisError::parse("ingest_payload", err.to_string()))
}

/// Canonical JSON payload for the [`StepKind::Fusion`] ledger step.
///
/// # Errors
/// Returns [`AegisError::Parse`] if serialization fails.
pub fn fusion_step_payload(incidents: &[CorrelatedIncident]) -> Result<Value, AegisError> {
    serde_json::to_value(serde_json::json!({
        "incident_count": incidents.len(),
        "incidents": incidents.iter().map(|inc| serde_json::json!({
            "id": inc.id,
            "risk_score": inc.risk_score,
            "severity": inc.severity,
            "total_events": inc.total_events,
            "deduplicated_repeats": inc.deduplicated_repeats,
            "tactics": inc.tactics,
            "techniques": inc.techniques,
            "alert_ids": inc.alert_ids,
        })).collect::<Vec<_>>(),
    }))
    .map_err(|err| AegisError::parse("fusion_payload", err.to_string()))
}

/// Canonical JSON payload for the [`StepKind::SkillMatch`] ledger step.
///
/// # Errors
/// Returns [`AegisError::Parse`] if serialization fails.
pub fn skill_match_step_payload(
    matched_skills: &BTreeMap<IncidentId, Vec<MatchedSkill>>,
) -> Result<Value, AegisError> {
    serde_json::to_value(serde_json::json!({
        "matched_skills": matched_skills,
    }))
    .map_err(|err| AegisError::parse("skill_match_payload", err.to_string()))
}

/// Canonical JSON payload for the [`StepKind::Triage`] ledger step.
///
/// # Errors
/// Returns [`AegisError::Parse`] if serialization fails.
pub fn triage_step_payload(
    decisions: &BTreeMap<IncidentId, TriageDecision>,
) -> Result<Value, AegisError> {
    serde_json::to_value(serde_json::json!({
        "decisions": decisions,
    }))
    .map_err(|err| AegisError::parse("triage_payload", err.to_string()))
}

/// Canonical JSON payload for the [`StepKind::Report`] ledger step.
///
/// # Errors
/// Returns [`AegisError::Parse`] if serialization fails.
pub fn report_step_payload(
    report_digest: &Sha256Digest,
    incident_count: usize,
) -> Result<Value, AegisError> {
    serde_json::to_value(serde_json::json!({
        "report_digest": report_digest,
        "incident_count": incident_count,
    }))
    .map_err(|err| AegisError::parse("report_payload", err.to_string()))
}

/// Streaming append-only SHA-256 hash-chained `ledger.jsonl` writer.
#[derive(Debug)]
pub struct LedgerWriter {
    writer: BufWriter<File>,
    next_seq: u64,
    prev_hash: Sha256Digest,
    entries: Vec<LedgerEntry>,
}

impl LedgerWriter {
    /// Create or truncate a `ledger.jsonl` file and initialize an empty hash chain.
    ///
    /// # Errors
    /// Returns [`AegisError::Io`] if parent directories or the file cannot be created.
    pub fn create(path: &Path) -> Result<Self, AegisError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| AegisError::io(parent, err))?;
        }
        let file = File::create(path).map_err(|err| AegisError::io(path, err))?;
        Ok(Self {
            writer: BufWriter::new(file),
            next_seq: 0,
            prev_hash: Sha256Digest::genesis(),
            entries: Vec::new(),
        })
    }

    /// Seal and append a pipeline step entry to the cryptographic hash chain.
    ///
    /// # Errors
    /// Returns [`AegisError::Parse`] on serialization failure or [`AegisError::Io`] on write failure.
    pub fn append_step(
        &mut self,
        step: StepKind,
        payload: Value,
    ) -> Result<LedgerEntry, AegisError> {
        let seq = self.next_seq;
        let timestamp = Utc::now();
        let payload_hash = Sha256Digest::from_json(&payload)?;
        let entry_hash = compute_entry_hash(
            &EntryHeader {
                seq,
                timestamp: &timestamp,
                step,
                prev_hash: &self.prev_hash,
                payload_hash: &payload_hash,
            },
            &payload,
        )?;

        let entry = LedgerEntry {
            seq,
            timestamp,
            step,
            prev_hash: self.prev_hash.clone(),
            payload_hash,
            entry_hash: entry_hash.clone(),
            payload,
        };

        let line = serde_json::to_string(&entry)
            .map_err(|err| AegisError::parse("ledger_entry", err.to_string()))?;
        writeln!(self.writer, "{line}").map_err(|err| AegisError::io("ledger.jsonl", err))?;

        self.next_seq = self.next_seq.saturating_add(1);
        self.prev_hash = entry_hash;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Flush buffered writes and return the final head hash and total entry count.
    ///
    /// # Errors
    /// Returns [`AegisError::Io`] if flushing the ledger file fails.
    pub fn finish(mut self) -> Result<(Sha256Digest, u64), AegisError> {
        self.writer
            .flush()
            .map_err(|err| AegisError::io("ledger.jsonl", err))?;
        Ok((self.prev_hash, self.next_seq))
    }
}

/// Independently verify every entry's sequence, `prev_hash` linkage, `payload_hash`,
/// and `entry_hash` in a `ledger.jsonl` file.
///
/// # Errors
/// Returns [`AegisError::Io`] if the ledger file cannot be opened or read, or
/// [`AegisError::Parse`] if canonical recomputation fails internally.
pub fn verify_ledger(path: &Path) -> Result<LedgerStatus, AegisError> {
    let entries = match read_ledger_entries(path) {
        Ok(entries) => entries,
        Err(AegisError::LedgerTamper { seq, reason }) => {
            return Ok(LedgerStatus::Tampered { seq, reason });
        }
        Err(other) => return Err(other),
    };

    if entries.is_empty() {
        return Ok(LedgerStatus::Tampered {
            seq: 0,
            reason: "ledger contains zero entries".to_owned(),
        });
    }

    let mut expected_seq = 0_u64;
    let mut expected_prev = Sha256Digest::genesis();

    for entry in entries {
        if entry.seq != expected_seq {
            return Ok(LedgerStatus::Tampered {
                seq: expected_seq,
                reason: format!("expected seq {expected_seq}, found {}", entry.seq),
            });
        }
        if entry.prev_hash != expected_prev {
            return Ok(LedgerStatus::Tampered {
                seq: entry.seq,
                reason: format!(
                    "prev_hash mismatch: expected {}, found {}",
                    expected_prev, entry.prev_hash
                ),
            });
        }

        let computed_payload_hash = Sha256Digest::from_json(&entry.payload)?;
        if entry.payload_hash != computed_payload_hash {
            return Ok(LedgerStatus::Tampered {
                seq: entry.seq,
                reason: format!(
                    "payload_hash mismatch: expected {computed_payload_hash}, found {}",
                    entry.payload_hash
                ),
            });
        }

        let computed_entry_hash = compute_entry_hash(
            &EntryHeader {
                seq: entry.seq,
                timestamp: &entry.timestamp,
                step: entry.step,
                prev_hash: &entry.prev_hash,
                payload_hash: &entry.payload_hash,
            },
            &entry.payload,
        )?;
        if entry.entry_hash != computed_entry_hash {
            return Ok(LedgerStatus::Tampered {
                seq: entry.seq,
                reason: format!(
                    "entry_hash mismatch: expected {computed_entry_hash}, found {}",
                    entry.entry_hash
                ),
            });
        }

        expected_seq = expected_seq.saturating_add(1);
        expected_prev = entry.entry_hash;
    }

    Ok(LedgerStatus::Valid {
        entries: expected_seq,
        head_hash: expected_prev,
    })
}

/// Read all entries from a `ledger.jsonl` file.
///
/// # Errors
/// Returns [`AegisError::Io`] on I/O errors or [`AegisError::LedgerTamper`] if any non-empty line
/// fails JSON deserialization.
pub fn read_ledger_entries(path: &Path) -> Result<Vec<LedgerEntry>, AegisError> {
    let file = File::open(path).map_err(|err| AegisError::io(path, err))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|err| AegisError::io(path, err))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let seq = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        let entry: LedgerEntry =
            serde_json::from_str(trimmed).map_err(|err| AegisError::LedgerTamper {
                seq,
                reason: format!("corrupted JSON at line {}: {err}", idx.saturating_add(1)),
            })?;
        entries.push(entry);
    }

    Ok(entries)
}

/// Verify cryptographic ledger integrity and replay deterministic pipeline stages from a saved
/// `bundle.json` + `skills/` directory to prove bit-for-bit reproducibility.
///
/// # Errors
/// Returns [`AegisError::LedgerTamper`] if the hash chain is invalid, [`AegisError::ReplayMismatch`]
/// if re-computed deterministic outputs diverge from the recorded ledger or bundle, or
/// [`AegisError::Io`] / [`AegisError::Parse`] on file read failures.
pub fn replay_bundle(
    ledger_path: &Path,
    bundle_path: &Path,
    skills_dir: &Path,
) -> Result<ReplayReport, AegisError> {
    let ledger_status = verify_ledger(ledger_path)?;
    let (entry_count, head_hash) = match &ledger_status {
        LedgerStatus::Valid { entries, head_hash } => (*entries, head_hash.clone()),
        LedgerStatus::Tampered { seq, reason } => {
            return Err(AegisError::LedgerTamper {
                seq: *seq,
                reason: reason.clone(),
            });
        }
    };

    let entries = read_ledger_entries(ledger_path)?;
    let bundle_raw =
        fs::read_to_string(bundle_path).map_err(|err| AegisError::io(bundle_path, err))?;
    let bundle: DecisionBundle = serde_json::from_str(&bundle_raw)
        .map_err(|err| AegisError::parse(bundle_path.display().to_string(), err.to_string()))?;

    if bundle.ledger_entry_count != entry_count || bundle.ledger_head_hash != head_hash {
        return Err(AegisError::ReplayMismatch {
            step: "ledger_head".to_owned(),
            reason: format!(
                "bundle head ({}, {} entries) does not match verified ledger ({}, {} entries)",
                bundle.ledger_head_hash, bundle.ledger_entry_count, head_hash, entry_count
            ),
        });
    }

    let mut checked = 0_usize;
    let mut notes = Vec::new();

    // 1. Verify Ingest step payload hash
    let ingest_payload = ingest_step_payload(&bundle.input_digest, &bundle.alerts)?;
    verify_step_payload(&entries, StepKind::Ingest, &ingest_payload)?;
    checked = checked.saturating_add(1);

    // 2. Re-run deterministic Fusion and verify exact equality + payload hash
    let replayed_incidents = correlate_alerts(&bundle.alerts, bundle.window_seconds)?;
    if replayed_incidents != bundle.incidents {
        return Err(AegisError::ReplayMismatch {
            step: "fusion".to_owned(),
            reason: "replayed correlated incidents differ from recorded bundle".to_owned(),
        });
    }
    let fusion_payload = fusion_step_payload(&replayed_incidents)?;
    verify_step_payload(&entries, StepKind::Fusion, &fusion_payload)?;
    checked = checked.saturating_add(1);

    // 3. Re-run deterministic SkillMatch and verify exact equality + payload hash
    let runbooks = load_skills_dir(skills_dir)?;
    let mut replayed_skills = BTreeMap::new();
    for incident in &replayed_incidents {
        replayed_skills.insert(incident.id.clone(), match_skills(incident, &runbooks));
    }
    if replayed_skills != bundle.matched_skills {
        return Err(AegisError::ReplayMismatch {
            step: "skill_match".to_owned(),
            reason: "replayed skill runbook matches differ from recorded bundle".to_owned(),
        });
    }
    let skill_payload = skill_match_step_payload(&replayed_skills)?;
    verify_step_payload(&entries, StepKind::SkillMatch, &skill_payload)?;
    checked = checked.saturating_add(1);

    // 4. Re-run deterministic Offline triage if bundle ran in offline mode
    if matches!(bundle.requested_mode, TriageMode::Offline) {
        let mut replayed_decisions = BTreeMap::new();
        for incident in &replayed_incidents {
            let empty_skills = Vec::new();
            let skills_for_inc = replayed_skills.get(&incident.id).unwrap_or(&empty_skills);
            replayed_decisions.insert(
                incident.id.clone(),
                triage_offline(incident, skills_for_inc, TriageMode::Offline, None, None),
            );
        }
        if replayed_decisions != bundle.decisions {
            return Err(AegisError::ReplayMismatch {
                step: "triage".to_owned(),
                reason: "replayed offline triage decisions differ from recorded bundle".to_owned(),
            });
        }
        let triage_payload = triage_step_payload(&replayed_decisions)?;
        verify_step_payload(&entries, StepKind::Triage, &triage_payload)?;
        checked = checked.saturating_add(1);
        notes.push(
            "Offline triage decisions verified bit-for-bit against cryptographic ledger."
                .to_owned(),
        );
    } else {
        notes.push(format!(
            "Mode `{}` recorded LLM-assisted triage; verified ingest, fusion, skill matching, and cryptographic ledger chain.",
            bundle.requested_mode
        ));
    }

    Ok(ReplayReport {
        verified: true,
        ledger_status,
        deterministic_steps_checked: checked,
        incidents_reproduced: replayed_incidents.len(),
        recorded_mode: bundle.requested_mode,
        notes,
    })
}

fn verify_step_payload(
    entries: &[LedgerEntry],
    step: StepKind,
    expected_payload: &Value,
) -> Result<(), AegisError> {
    let expected_hash = Sha256Digest::from_json(expected_payload)?;
    let Some(recorded) = entries.iter().find(|entry| entry.step == step) else {
        return Err(AegisError::ReplayMismatch {
            step: step.as_str().to_owned(),
            reason: format!("missing `{step}` step in ledger"),
        });
    };
    if recorded.payload_hash != expected_hash {
        return Err(AegisError::ReplayMismatch {
            step: step.as_str().to_owned(),
            reason: format!(
                "payload hash mismatch: recorded {}, replayed {expected_hash}",
                recorded.payload_hash
            ),
        });
    }
    Ok(())
}
