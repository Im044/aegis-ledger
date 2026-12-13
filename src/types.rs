//! Core domain types, validated newtypes, and exhaustive enums for `aegis-ledger`.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AegisError;

/// Validated non-empty identifier for a normalized security alert.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AlertId(String);

impl AlertId {
    /// Borrow the underlying identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AlertId {
    type Error = AegisError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AegisError::validation(
                "alert_id",
                "alert identifier must not be empty",
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(AegisError::validation(
                "alert_id",
                "alert identifier must not contain control characters",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }
}

impl FromStr for AlertId {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

impl From<AlertId> for String {
    fn from(id: AlertId) -> Self {
        id.0
    }
}

impl fmt::Display for AlertId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-empty identifier for a correlated security incident.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IncidentId(String);

impl IncidentId {
    /// Borrow the underlying incident identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for IncidentId {
    type Error = AegisError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AegisError::validation(
                "incident_id",
                "incident identifier must not be empty",
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(AegisError::validation(
                "incident_id",
                "incident identifier must not contain control characters",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }
}

impl FromStr for IncidentId {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

impl From<IncidentId> for String {
    fn from(id: IncidentId) -> Self {
        id.0
    }
}

impl fmt::Display for IncidentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated lowercase 64-hex-character SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Compute the SHA-256 digest of a raw byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let encoded = hex::encode(hasher.finalize());
        Self(encoded)
    }

    /// Compute the canonical SHA-256 digest of a serializable value.
    ///
    /// # Errors
    /// Returns [`AegisError::Parse`] if JSON serialization fails.
    pub fn from_json<T: Serialize>(value: &T) -> Result<Self, AegisError> {
        let canonical = serde_json::to_vec(value)
            .map_err(|err| AegisError::parse("canonical_json", err.to_string()))?;
        Ok(Self::from_bytes(&canonical))
    }

    /// Return the all-zero genesis digest used as `prev_hash` for sequence `0`.
    pub fn genesis() -> Self {
        Self("0".repeat(64))
    }

    /// Borrow the 64-character lowercase hexadecimal string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = AegisError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        if raw.len() != 64 {
            return Err(AegisError::validation(
                "sha256_digest",
                format!("expected 64 hex chars, got {}", raw.len()),
            ));
        }
        if !raw
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(AegisError::validation(
                "sha256_digest",
                "digest must contain only lowercase hexadecimal characters",
            ));
        }
        Ok(Self(raw))
    }
}

impl FromStr for Sha256Digest {
    type Err = AegisError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

impl From<Sha256Digest> for String {
    fn from(digest: Sha256Digest) -> Self {
        digest.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strictly positive correlation window duration in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct WindowSeconds(NonZeroU64);

impl WindowSeconds {
    /// Construct a validated positive window duration in seconds.
    ///
    /// # Errors
    /// Returns [`AegisError::Validation`] if `seconds` is zero.
    pub fn try_new(seconds: u64) -> Result<Self, AegisError> {
        NonZeroU64::new(seconds).map(Self).ok_or_else(|| {
            AegisError::validation("window_seconds", "correlation window must be > 0 seconds")
        })
    }

    /// Return the underlying duration in seconds.
    pub const fn as_u64(self) -> u64 {
        self.0.get()
    }
}

impl TryFrom<u64> for WindowSeconds {
    type Error = AegisError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<WindowSeconds> for u64 {
    fn from(window: WindowSeconds) -> Self {
        window.as_u64()
    }
}

impl fmt::Display for WindowSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0)
    }
}

/// Telemetry source classification for ingested security alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSource {
    /// Windows Event Log telemetry (Security, System, PowerShell).
    WindowsEvent,
    /// Sysmon host process/network/file telemetry.
    Sysmon,
    /// AWS `CloudTrail` / IAM audit telemetry.
    CloudTrail,
    /// Microsoft Entra ID / Azure AD sign-in and audit telemetry.
    EntraId,
    /// Network firewall or perimeter IDS/IPS telemetry.
    Firewall,
    /// Endpoint Detection and Response (EDR) telemetry.
    Edr,
    /// Other SIEM or custom telemetry source.
    Other,
}

impl AlertSource {
    /// Stable lowercase identifier for serialization and display.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsEvent => "windows_event",
            Self::Sysmon => "sysmon",
            Self::CloudTrail => "cloud_trail",
            Self::EntraId => "entra_id",
            Self::Firewall => "firewall",
            Self::Edr => "edr",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for AlertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertSource {
    type Err = AegisError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "windows" | "windows_event" | "winevent" | "security" => Ok(Self::WindowsEvent),
            "sysmon" => Ok(Self::Sysmon),
            "cloudtrail" | "cloud_trail" | "aws_cloudtrail" | "iam" => Ok(Self::CloudTrail),
            "entra" | "entra_id" | "azure_ad" | "azuread" => Ok(Self::EntraId),
            "firewall" | "fw" | "netflow" | "ids" => Ok(Self::Firewall),
            "edr" | "defender" | "crowdstrike" | "sentinelone" => Ok(Self::Edr),
            "other" | "custom" => Ok(Self::Other),
            _ => Err(AegisError::validation(
                "alert_source",
                format!("unknown alert source `{raw}`"),
            )),
        }
    }
}

/// Normalized severity level of an alert or incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Low severity signal.
    Low,
    /// Medium severity signal.
    Medium,
    /// High severity signal.
    High,
    /// Critical severity signal.
    Critical,
}

impl Severity {
    /// Numeric severity weight (`1..=4`) used in composite risk scoring.
    pub const fn weight(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Stable lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Derive a [`Severity`] from a composite `0..=100` score.
    pub const fn from_score(score: u8) -> Self {
        match score {
            0..=29 => Self::Low,
            30..=59 => Self::Medium,
            60..=84 => Self::High,
            85..=u8::MAX => Self::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = AegisError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" | "info" | "informational" | "1" => Ok(Self::Low),
            "medium" | "med" | "moderate" | "2" => Ok(Self::Medium),
            "high" | "3" => Ok(Self::High),
            "critical" | "crit" | "4" => Ok(Self::Critical),
            _ => Err(AegisError::validation(
                "severity",
                format!("unknown severity `{raw}`"),
            )),
        }
    }
}

/// Triage execution mode controlling local-only vs LLM-assisted analysis.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum TriageMode {
    /// 100% deterministic local rule/heuristic evaluation with zero network calls.
    Offline,
    /// Local Ollama `/api/chat` provider with automatic deterministic fallback.
    Ollama,
    /// Google Gemini `generateContent` REST provider with deterministic fallback.
    Gemini,
    /// `OpenAI`-compatible `/chat/completions` provider with deterministic fallback.
    OpenAiCompat,
}

impl TriageMode {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Ollama => "ollama",
            Self::Gemini => "gemini",
            Self::OpenAiCompat => "openai-compat",
        }
    }
}

impl fmt::Display for TriageMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discrete decision pipeline step recorded in the cryptographic ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Streaming alert ingestion and normalization.
    Ingest,
    /// Sliding-window pivot correlation and MITRE mapping.
    Fusion,
    /// Markdown+YAML SOC runbook matching.
    SkillMatch,
    /// SOC L2 incident verdict generation (offline or provider-backed).
    Triage,
    /// Final Markdown/JSON bundle emission.
    Report,
}

impl StepKind {
    /// Stable lowercase name for display and verification messages.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Fusion => "fusion",
            Self::SkillMatch => "skill_match",
            Self::Triage => "triage",
            Self::Report => "report",
        }
    }

    /// Whether this step's payload is 100% deterministic given identical inputs.
    pub const fn is_deterministic_for_mode(self, mode: TriageMode) -> bool {
        match self {
            Self::Ingest | Self::Fusion | Self::SkillMatch => true,
            Self::Triage | Self::Report => matches!(mode, TriageMode::Offline),
        }
    }
}

impl fmt::Display for StepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SOC L2 triage classification verdict for a correlated incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Confirmed malicious or high-confidence attack activity requiring containment.
    TruePositive,
    /// Anomalous or multi-signal suspicious activity requiring analyst investigation.
    Suspicious,
    /// Authorized administrative, pentest, or expected security tool activity.
    BenignPositive,
    /// Non-malicious detection noise or misconfigured rule firing.
    FalsePositive,
}

impl Verdict {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruePositive => "true_positive",
            Self::Suspicious => "suspicious",
            Self::BenignPositive => "benign_positive",
            Self::FalsePositive => "false_positive",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Verdict {
    type Err = AegisError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "true_positive" | "tp" | "malicious" => Ok(Self::TruePositive),
            "suspicious" | "needs_investigation" | "escalate" => Ok(Self::Suspicious),
            "benign_positive" | "bp" | "benign" => Ok(Self::BenignPositive),
            "false_positive" | "fp" => Ok(Self::FalsePositive),
            _ => Err(AegisError::validation(
                "verdict",
                format!("unknown verdict `{raw}`"),
            )),
        }
    }
}

/// Verification status returned by independent ledger integrity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LedgerStatus {
    /// All entries passed sequence, previous-hash, and entry-hash verification.
    Valid {
        /// Total verified ledger entries.
        entries: u64,
        /// Final SHA-256 entry hash in the chain.
        head_hash: Sha256Digest,
    },
    /// Tampering or structural corruption was detected at a specific sequence.
    Tampered {
        /// Zero-based sequence index of the offending entry.
        seq: u64,
        /// Explanation of the detected integrity failure.
        reason: String,
    },
}

/// Pivotable entity attributes extracted from a security alert.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityPivots {
    /// Source IP address (IPv4/IPv6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    /// Destination IP address (IPv4/IPv6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    /// Destination network port if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    /// Affected hostname or computer name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Associated user principal, account, or IAM ARN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Process executable name or image path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// Process SHA-256 hash when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_hash: Option<String>,
    /// Full command line when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
}

/// Canonical normalized alert emitted by [`crate::ingest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedAlert {
    /// Unique alert identifier.
    pub id: AlertId,
    /// UTC event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Classified telemetry source.
    pub source: AlertSource,
    /// Normalized severity.
    pub severity: Severity,
    /// Short alert title or rule name.
    pub title: String,
    /// Optional event ID or cloud action name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_code: Option<String>,
    /// Optional action outcome (e.g. `failure`, `allowed`, `blocked`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Extracted pivot entities.
    pub pivots: EntityPivots,
    /// Optional MITRE ATT&CK tactic pre-tagged by source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    /// Optional MITRE ATT&CK technique ID pre-tagged by source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    /// Normalized detection tags for skill matching.
    pub tags: Vec<String>,
    /// Deterministic SHA-256 digest of the canonical raw input event.
    pub raw_digest: Sha256Digest,
    /// Preserved supplementary key-value attributes (sorted deterministically).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

/// Correlated SOC incident produced by [`crate::fusion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    /// Deterministic incident identifier derived from its canonical seed.
    pub id: IncidentId,
    /// Short descriptive incident title.
    pub title: String,
    /// Earliest alert timestamp in the incident cluster.
    pub first_seen: DateTime<Utc>,
    /// Latest alert timestamp in the incident cluster.
    pub last_seen: DateTime<Utc>,
    /// Composite risk score (`0..=100`).
    pub risk_score: u8,
    /// Derived incident severity.
    pub severity: Severity,
    /// Total raw events absorbed (including deduplicated repeats).
    pub total_events: usize,
    /// Count of deduplicated repeat events collapsed during fusion.
    pub deduplicated_repeats: usize,
    /// Distinct telemetry sources contributing to this incident.
    pub sources: Vec<AlertSource>,
    /// Ordered MITRE ATT&CK tactics observed in this incident.
    pub tactics: Vec<String>,
    /// Ordered MITRE ATT&CK technique IDs observed in this incident.
    pub techniques: Vec<String>,
    /// Unique `src_ip` pivots observed.
    pub src_ips: Vec<String>,
    /// Unique `host` pivots observed.
    pub hosts: Vec<String>,
    /// Unique `user` pivots observed.
    pub users: Vec<String>,
    /// Unique `process_hash` pivots observed.
    pub process_hashes: Vec<String>,
    /// Correlated unique alert IDs in chronological order.
    pub alert_ids: Vec<AlertId>,
    /// Canonical alert objects retained in the incident.
    pub alerts: Vec<NormalizedAlert>,
    /// Matched detection tags across correlated alerts.
    pub tags: Vec<String>,
}

/// Parsed Markdown+YAML SOC L2 runbook skill pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillRunbook {
    /// Stable runbook identifier.
    pub id: String,
    /// Human-readable runbook name.
    pub name: String,
    /// MITRE ATT&CK tactics covered by this runbook.
    pub tactics: Vec<String>,
    /// MITRE ATT&CK technique IDs covered by this runbook.
    pub techniques: Vec<String>,
    /// Matching tags/keywords.
    pub tags: Vec<String>,
    /// Minimum incident severity floor to prefer this runbook.
    pub severity_floor: Severity,
    /// Optional KQL pivot query template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kql_query: Option<String>,
    /// Optional Splunk SPL pivot query template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub splunk_query: Option<String>,
    /// Optional `OSQuery` SQL pivot query template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osquery: Option<String>,
    /// Prescriptive SOC containment actions.
    pub containment_actions: Vec<String>,
    /// Markdown runbook body summary.
    pub summary: String,
    /// Source filename relative to the skills directory.
    pub source_file: String,
}

/// Skill runbook attached to a correlated incident with match provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedSkill {
    /// Matched runbook identifier.
    pub skill_id: String,
    /// Matched runbook name.
    pub skill_name: String,
    /// Deterministic match score.
    pub match_score: u32,
    /// Reasons why the runbook matched (tactics/techniques/tags).
    pub match_reasons: Vec<String>,
    /// Interpolated KQL pivot query if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kql_query: Option<String>,
    /// Interpolated Splunk SPL pivot query if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub splunk_query: Option<String>,
    /// Interpolated `OSQuery` query if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osquery: Option<String>,
    /// Recommended containment actions from the runbook.
    pub containment_actions: Vec<String>,
}

/// Provenance describing which triage mode and provider produced a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderProvenance {
    /// Mode requested by the operator (`offline`, `ollama`, `gemini`, `openai-compat`).
    pub requested_mode: TriageMode,
    /// Mode that actually produced the final decision (`offline` on fallback).
    pub executed_mode: TriageMode,
    /// Provider name (e.g., `deterministic-rules`, `ollama`, `gemini`, `openai-compat`).
    pub provider_name: String,
    /// Model identifier when an LLM was invoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Explicit explanation recorded whenever automatic fallback occurred.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Structured SOC L2 triage decision for an incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageDecision {
    /// Incident identifier.
    pub incident_id: IncidentId,
    /// Final SOC L2 classification verdict.
    pub verdict: Verdict,
    /// Confidence score (`0..=100`).
    pub confidence: u8,
    /// Concise executive summary for L2/L3 escalation or closure.
    pub summary: String,
    /// Key technical evidence supporting the verdict.
    pub evidence_highlights: Vec<String>,
    /// Prioritized remediation and containment recommendations.
    pub recommended_actions: Vec<String>,
    /// Provider execution and fallback provenance.
    pub provenance: ProviderProvenance,
}

/// Single tamper-evident SHA-256 hash-chained entry in `ledger.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// Zero-based monotonically increasing sequence number.
    pub seq: u64,
    /// UTC timestamp recorded when this entry was sealed.
    pub timestamp: DateTime<Utc>,
    /// Pipeline stage represented by this entry.
    pub step: StepKind,
    /// Hash of the preceding entry (or [`Sha256Digest::genesis()`] for `seq == 0`).
    pub prev_hash: Sha256Digest,
    /// SHA-256 digest of the canonical `payload` JSON value.
    pub payload_hash: Sha256Digest,
    /// Canonical SHA-256 digest sealing `(seq, timestamp, step, prev_hash, payload_hash, payload)`.
    pub entry_hash: Sha256Digest,
    /// Structured step payload recorded in the decision ledger.
    pub payload: serde_json::Value,
}

/// Complete portable incident triage bundle written as `bundle.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionBundle {
    /// Bundle schema version.
    pub schema_version: String,
    /// Correlation window used during fusion.
    pub window_seconds: WindowSeconds,
    /// Requested triage mode.
    pub requested_mode: TriageMode,
    /// SHA-256 digest of the raw input alert stream.
    pub input_digest: Sha256Digest,
    /// Normalized alerts ingested from the input stream.
    pub alerts: Vec<NormalizedAlert>,
    /// Correlated incidents produced by alert fusion.
    pub incidents: Vec<CorrelatedIncident>,
    /// Skill runbooks matched per incident ID.
    pub matched_skills: BTreeMap<IncidentId, Vec<MatchedSkill>>,
    /// SOC L2 triage decisions per incident ID.
    pub decisions: BTreeMap<IncidentId, TriageDecision>,
    /// Final ledger head SHA-256 digest.
    pub ledger_head_hash: Sha256Digest,
    /// Total number of ledger entries recorded.
    pub ledger_entry_count: u64,
}

/// Result summary emitted by deterministic replay verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Whether both cryptographic verification and deterministic replay succeeded.
    pub verified: bool,
    /// Ledger verification result.
    pub ledger_status: LedgerStatus,
    /// Number of deterministic pipeline steps verified against recorded payload hashes.
    pub deterministic_steps_checked: usize,
    /// Incident count reproduced during replay.
    pub incidents_reproduced: usize,
    /// Requested mode recorded in the bundle.
    pub recorded_mode: TriageMode,
    /// Human-readable verification notes.
    pub notes: Vec<String>,
}
