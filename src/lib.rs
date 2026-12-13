//! `aegis-ledger` — Local-first SOC L2 Alert Fusion, Skill-Pack Runbook, & Replayable Cryptographic Decision Ledger.

pub mod error;
pub mod fusion;
pub mod ingest;
pub mod ledger;
pub mod report;
pub mod skills;
pub mod triage;
pub mod types;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::AegisError;
use crate::fusion::correlate_alerts;
use crate::ingest::ingest_file;
use crate::ledger::{
    LedgerWriter, fusion_step_payload, ingest_step_payload, report_step_payload,
    skill_match_step_payload, triage_step_payload,
};
use crate::report::{render_markdown_report, write_report_and_bundle};
use crate::skills::{load_skills_dir, match_skills};
use crate::triage::{TriageConfig, triage_incident};
use crate::types::{DecisionBundle, Sha256Digest, StepKind, WindowSeconds};

/// Schema version tag embedded into generated [`DecisionBundle`] artifacts.
pub const BUNDLE_SCHEMA_VERSION: &str = "aegis-ledger/v1";

/// Output artifact paths produced by [`run_triage_pipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageArtifacts {
    /// Path to the cryptographic SHA-256 hash-chained `ledger.jsonl`.
    pub ledger_path: PathBuf,
    /// Path to the Markdown SOC L2 report `report.md`.
    pub report_path: PathBuf,
    /// Path to the portable JSON decision bundle `bundle.json`.
    pub bundle_path: PathBuf,
    /// Completed bundle summary.
    pub bundle: DecisionBundle,
}

/// Execute the full end-to-end SOC L2 triage pipeline:
/// `ingest` -> `fusion` -> `skills` -> `triage` -> `ledger` -> `report`.
///
/// # Errors
/// Returns an [`AegisError`] if input ingestion, skill loading, fusion, ledger writing, or
/// report emission fails. External provider errors fall back cleanly to deterministic offline
/// triage and are recorded inside the bundle and cryptographic ledger.
pub fn run_triage_pipeline(
    input_path: &Path,
    skills_dir: &Path,
    out_dir: &Path,
    window: WindowSeconds,
    config: &TriageConfig,
) -> Result<TriageArtifacts, AegisError> {
    std::fs::create_dir_all(out_dir).map_err(|err| AegisError::io(out_dir, err))?;
    let ledger_path = out_dir.join("ledger.jsonl");
    let mut writer = LedgerWriter::create(&ledger_path)?;

    // Step 1: Streaming alert ingestion
    let ingest_result = ingest_file(input_path)?;
    let ingest_payload = ingest_step_payload(&ingest_result.input_digest, &ingest_result.alerts)?;
    let _ = writer.append_step(StepKind::Ingest, ingest_payload)?;

    // Step 2: Sliding-window alert fusion + MITRE ATT&CK mapping
    let incidents = correlate_alerts(&ingest_result.alerts, window)?;
    let fusion_payload = fusion_step_payload(&incidents)?;
    let _ = writer.append_step(StepKind::Fusion, fusion_payload)?;

    // Step 3: Skill runbook loading & matching
    let runbooks = load_skills_dir(skills_dir)?;
    let mut matched_skills = BTreeMap::new();
    for incident in &incidents {
        matched_skills.insert(incident.id.clone(), match_skills(incident, &runbooks));
    }
    let skill_payload = skill_match_step_payload(&matched_skills)?;
    let _ = writer.append_step(StepKind::SkillMatch, skill_payload)?;

    // Step 4: SOC L2 triage (offline deterministic or LLM with deterministic fallback)
    let mut decisions = BTreeMap::new();
    for incident in &incidents {
        let empty = Vec::new();
        let skills_for_inc = matched_skills.get(&incident.id).unwrap_or(&empty);
        let decision = triage_incident(incident, skills_for_inc, config);
        decisions.insert(incident.id.clone(), decision);
    }
    let triage_payload = triage_step_payload(&decisions)?;
    let _ = writer.append_step(StepKind::Triage, triage_payload)?;

    // Step 5: Report generation & final ledger seal
    let mut bundle = DecisionBundle {
        schema_version: BUNDLE_SCHEMA_VERSION.to_owned(),
        window_seconds: window,
        requested_mode: config.mode,
        input_digest: ingest_result.input_digest,
        alerts: ingest_result.alerts,
        incidents,
        matched_skills,
        decisions,
        ledger_head_hash: Sha256Digest::genesis(),
        ledger_entry_count: 0,
    };

    let provisional_report = render_markdown_report(&bundle);
    let report_digest = Sha256Digest::from_bytes(provisional_report.as_bytes());
    let report_payload = report_step_payload(&report_digest, bundle.incidents.len())?;
    let _ = writer.append_step(StepKind::Report, report_payload)?;

    let (head_hash, entry_count) = writer.finish()?;
    bundle.ledger_head_hash = head_hash;
    bundle.ledger_entry_count = entry_count;

    let final_report = render_markdown_report(&bundle);
    let (report_path, bundle_path) = write_report_and_bundle(out_dir, &final_report, &bundle)?;

    Ok(TriageArtifacts {
        ledger_path,
        report_path,
        bundle_path,
        bundle,
    })
}
