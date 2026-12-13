//! Streaming JSONL and JSON alert ingestion and multi-source normalization.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AegisError;
use crate::types::{AlertId, AlertSource, EntityPivots, NormalizedAlert, Severity, Sha256Digest};

/// Result returned by streaming alert ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestResult {
    /// Deterministic SHA-256 digest of the ingested raw stream bytes/lines.
    pub input_digest: Sha256Digest,
    /// Normalized alerts in deterministic stream order.
    pub alerts: Vec<NormalizedAlert>,
    /// Count of non-empty records processed.
    pub records_read: usize,
}

/// Stream and normalize alerts from a file path (`.jsonl` or `.json`).
///
/// # Errors
/// Returns [`AegisError::Io`] if the file cannot be opened or read, or
/// [`AegisError::Parse`] / [`AegisError::Validation`] if an alert record is invalid.
pub fn ingest_file(path: &Path) -> Result<IngestResult, AegisError> {
    let file = File::open(path).map_err(|err| AegisError::io(path, err))?;
    let reader = BufReader::new(file);
    let label = path.display().to_string();
    ingest_reader(reader, &label)
}

/// Stream and normalize alerts from any [`BufRead`] source.
///
/// Supports line-delimited JSONL (preferred streaming path) as well as a JSON array
/// (`[...]`) or wrapper object (`{"alerts": [...]}`).
///
/// # Errors
/// Returns [`AegisError::Io`] on stream read errors or [`AegisError::Parse`] /
/// [`AegisError::Validation`] on malformed alert objects.
pub fn ingest_reader<R: BufRead>(
    reader: R,
    source_label: &str,
) -> Result<IngestResult, AegisError> {
    let mut alerts = Vec::new();
    let mut raw_chunks = Vec::new();
    let mut buffered_multiline = String::new();
    let mut multiline_mode = false;
    let mut records_read = 0_usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let line = line_res.map_err(|err| AegisError::io(source_label, err))?;
        let trimmed = line.trim();
        if trimmed.is_empty() && !multiline_mode {
            continue;
        }

        if idx == 0 && trimmed.starts_with('[') {
            multiline_mode = true;
        }

        if multiline_mode {
            buffered_multiline.push_str(&line);
            buffered_multiline.push('\n');
            continue;
        }

        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(obj)) => {
                if let Some(Value::Array(items)) = obj.get("alerts") {
                    for (item_idx, item) in items.iter().enumerate() {
                        let Value::Object(item_obj) = item else {
                            return Err(AegisError::parse(
                                format!("{source_label}:line {line_no}:alerts[{item_idx}]"),
                                "expected JSON object inside `alerts` array",
                            ));
                        };
                        records_read = records_read.saturating_add(1);
                        raw_chunks.push(canonical_object_bytes(item_obj)?);
                        alerts.push(normalize_object(
                            item_obj,
                            &format!("{source_label}:line {line_no}:alerts[{item_idx}]"),
                            records_read,
                        )?);
                    }
                } else {
                    records_read = records_read.saturating_add(1);
                    raw_chunks.push(canonical_object_bytes(&obj)?);
                    alerts.push(normalize_object(
                        &obj,
                        &format!("{source_label}:line {line_no}"),
                        records_read,
                    )?);
                }
            }
            Ok(_) => {
                return Err(AegisError::parse(
                    format!("{source_label}:line {line_no}"),
                    "expected a JSON object per JSONL line",
                ));
            }
            Err(err) => {
                if alerts.is_empty() && trimmed.starts_with('{') {
                    // Could be pretty-printed JSON object wrapper across multiple lines.
                    multiline_mode = true;
                    buffered_multiline.push_str(&line);
                    buffered_multiline.push('\n');
                } else {
                    return Err(AegisError::parse(
                        format!("{source_label}:line {line_no}"),
                        err.to_string(),
                    ));
                }
            }
        }
    }

    if multiline_mode {
        let parsed: Value = serde_json::from_str(&buffered_multiline)
            .map_err(|err| AegisError::parse(source_label, err.to_string()))?;
        let items = match parsed {
            Value::Array(arr) => arr,
            Value::Object(mut obj) => match obj.remove("alerts") {
                Some(Value::Array(arr)) => arr,
                _ => vec![Value::Object(obj)],
            },
            _ => {
                return Err(AegisError::parse(
                    source_label,
                    "expected JSON array or object",
                ));
            }
        };

        for (item_idx, item) in items.iter().enumerate() {
            let Value::Object(item_obj) = item else {
                return Err(AegisError::parse(
                    format!("{source_label}[{item_idx}]"),
                    "expected JSON object in alert array",
                ));
            };
            records_read = records_read.saturating_add(1);
            raw_chunks.push(canonical_object_bytes(item_obj)?);
            alerts.push(normalize_object(
                item_obj,
                &format!("{source_label}[{item_idx}]"),
                records_read,
            )?);
        }
    }

    if alerts.is_empty() {
        return Err(AegisError::validation(
            "alerts",
            format!("no alerts found in `{source_label}`"),
        ));
    }

    let mut digest_buf = Vec::new();
    for chunk in raw_chunks {
        digest_buf.extend_from_slice(&chunk);
        digest_buf.push(b'\n');
    }
    let input_digest = Sha256Digest::from_bytes(&digest_buf);

    Ok(IngestResult {
        input_digest,
        alerts,
        records_read,
    })
}

fn canonical_object_bytes(obj: &Map<String, Value>) -> Result<Vec<u8>, AegisError> {
    let ordered: BTreeMap<&str, &Value> = obj.iter().map(|(k, v)| (k.as_str(), v)).collect();
    serde_json::to_vec(&ordered)
        .map_err(|err| AegisError::parse("canonical_alert", err.to_string()))
}

fn normalize_object(
    obj: &Map<String, Value>,
    context: &str,
    sequence_hint: usize,
) -> Result<NormalizedAlert, AegisError> {
    let raw_bytes = canonical_object_bytes(obj)?;
    let raw_digest = Sha256Digest::from_bytes(&raw_bytes);

    let timestamp = extract_timestamp(obj, context)?;
    let source = extract_source(obj)?;
    let event_code = first_string(
        obj,
        &[
            "event_code",
            "event_id",
            "EventID",
            "eventName",
            "activityDisplayName",
        ],
    );
    let outcome = first_string(
        obj,
        &["outcome", "result", "status", "action", "ResultType"],
    )
    .map(|s| s.to_ascii_lowercase());

    let pivots = extract_pivots(obj);
    let title = extract_title(obj, source, event_code.as_deref());
    let severity = extract_severity(obj, &title, outcome.as_deref())?;

    let mitre_tactic = first_string(obj, &["mitre_tactic", "tactic", "tactics"]);
    let mitre_technique = first_string(obj, &["mitre_technique", "technique", "technique_id"]);

    let tags = collect_tags(
        obj,
        source,
        &title,
        (event_code.as_deref(), outcome.as_deref()),
        &pivots,
    );

    let id_str =
        first_string(obj, &["id", "alert_id", "eventID", "correlationId"]).unwrap_or_else(|| {
            let prefix: String = raw_digest.as_str().chars().take(12).collect();
            format!("ALRT-{sequence_hint:04}-{prefix}")
        });
    let id = AlertId::try_from(id_str)?;

    let mut attributes = BTreeMap::new();
    for (key, value) in obj {
        if !is_primary_field(key) {
            attributes.insert(key.clone(), value.clone());
        }
    }

    Ok(NormalizedAlert {
        id,
        timestamp,
        source,
        severity,
        title,
        event_code,
        outcome,
        pivots,
        mitre_tactic,
        mitre_technique,
        tags,
        raw_digest,
        attributes,
    })
}

fn is_primary_field(key: &str) -> bool {
    matches!(
        key,
        "id" | "alert_id"
            | "timestamp"
            | "time"
            | "@timestamp"
            | "eventTime"
            | "createdDateTime"
            | "source"
            | "log_source"
            | "provider"
            | "severity"
            | "title"
            | "rule_name"
            | "signature"
            | "src_ip"
            | "dst_ip"
            | "dst_port"
            | "host"
            | "user"
            | "process_name"
            | "process_hash"
            | "command_line"
            | "mitre_tactic"
            | "tactic"
            | "mitre_technique"
            | "technique"
            | "tags"
    )
}

fn extract_timestamp(obj: &Map<String, Value>, context: &str) -> Result<DateTime<Utc>, AegisError> {
    let raw = first_string(
        obj,
        &[
            "timestamp",
            "time",
            "@timestamp",
            "eventTime",
            "createdDateTime",
            "TimeCreated",
            "UtcTime",
        ],
    )
    .ok_or_else(|| AegisError::parse(context, "missing event timestamp field"))?;

    if let Ok(dt) = DateTime::parse_from_rfc3339(&raw) {
        return Ok(dt.with_timezone(&Utc));
    }

    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&raw, fmt) {
            return Ok(naive.and_utc());
        }
    }

    Err(AegisError::parse(
        context,
        format!("unrecognized timestamp format `{raw}`"),
    ))
}

fn extract_source(obj: &Map<String, Value>) -> Result<AlertSource, AegisError> {
    if let Some(explicit) = first_string(obj, &["source", "log_source", "provider"]) {
        return AlertSource::from_str(&explicit);
    }

    if obj.contains_key("eventSource") || obj.contains_key("userIdentity") {
        return Ok(AlertSource::CloudTrail);
    }
    if obj.contains_key("userPrincipalName") || obj.contains_key("riskLevelDuringSignIn") {
        return Ok(AlertSource::EntraId);
    }
    if obj.contains_key("Hashes") || obj.contains_key("ParentImage") || obj.contains_key("Image") {
        return Ok(AlertSource::Sysmon);
    }
    if obj.contains_key("EventID")
        || obj.contains_key("Channel")
        || obj.contains_key("TargetUserName")
    {
        return Ok(AlertSource::WindowsEvent);
    }
    if obj.contains_key("bytes_out")
        || obj.contains_key("dst_port")
        || obj.contains_key("destinationPort")
    {
        return Ok(AlertSource::Firewall);
    }
    if obj.contains_key("process_hash") || obj.contains_key("ProcessCommandLine") {
        return Ok(AlertSource::Edr);
    }

    Ok(AlertSource::Other)
}

fn extract_severity(
    obj: &Map<String, Value>,
    title: &str,
    outcome: Option<&str>,
) -> Result<Severity, AegisError> {
    if let Some(raw) = first_string(
        obj,
        &["severity", "level", "riskLevelDuringSignIn", "risk_level"],
    ) {
        return Severity::from_str(&raw);
    }

    let lower_title = title.to_ascii_lowercase();
    if lower_title.contains("critical")
        || lower_title.contains("admin")
        || lower_title.contains("exfil")
        || lower_title.contains("c2")
        || lower_title.contains("ransom")
    {
        return Ok(Severity::Critical);
    }
    if lower_title.contains("privilege")
        || lower_title.contains("encoded")
        || lower_title.contains("powershell")
        || lower_title.contains("beacon")
        || lower_title.contains("escalation")
    {
        return Ok(Severity::High);
    }
    if lower_title.contains("brute") || lower_title.contains("failed") || outcome == Some("failure")
    {
        return Ok(Severity::Medium);
    }

    Ok(Severity::Low)
}

fn extract_title(
    obj: &Map<String, Value>,
    source: AlertSource,
    event_code: Option<&str>,
) -> String {
    if let Some(title) = first_string(
        obj,
        &[
            "title",
            "rule_name",
            "signature",
            "alert_name",
            "activityDisplayName",
            "eventName",
        ],
    ) {
        return title;
    }

    event_code.map_or_else(
        || format!("{source} security alert"),
        |code| format!("{source} event {code}"),
    )
}

fn extract_pivots(obj: &Map<String, Value>) -> EntityPivots {
    let src_ip = first_string(
        obj,
        &[
            "src_ip",
            "sourceIPAddress",
            "ipAddress",
            "IpAddress",
            "SourceIp",
            "client_ip",
        ],
    );
    let dst_ip = first_string(
        obj,
        &[
            "dst_ip",
            "destinationIPAddress",
            "DestinationIp",
            "dest_ip",
            "remote_ip",
        ],
    );
    let dst_port = first_u16(
        obj,
        &["dst_port", "destinationPort", "DestinationPort", "port"],
    );
    let host = first_string(
        obj,
        &[
            "host",
            "hostname",
            "Computer",
            "computer",
            "ComputerName",
            "deviceName",
        ],
    );

    let user = first_string(
        obj,
        &[
            "user",
            "username",
            "userPrincipalName",
            "TargetUserName",
            "SubjectUserName",
            "AccountName",
        ],
    )
    .or_else(|| nested_string(obj, "userIdentity", "userName"))
    .or_else(|| nested_string(obj, "userIdentity", "arn"));

    let process_name = first_string(
        obj,
        &[
            "process_name",
            "Image",
            "process",
            "NewProcessName",
            "InitiatingProcessFileName",
        ],
    );

    let process_hash = first_string(obj, &["process_hash", "sha256", "file_hash"])
        .or_else(|| parse_sysmon_sha256(obj.get("Hashes")));

    let command_line = first_string(
        obj,
        &[
            "command_line",
            "CommandLine",
            "cmdline",
            "ProcessCommandLine",
        ],
    );

    EntityPivots {
        src_ip,
        dst_ip,
        dst_port,
        host,
        user,
        process_name,
        process_hash,
        command_line,
    }
}

fn parse_sysmon_sha256(hashes_val: Option<&Value>) -> Option<String> {
    let raw = hashes_val?.as_str()?;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if let Some(hash) = trimmed
            .strip_prefix("SHA256=")
            .or_else(|| trimmed.strip_prefix("sha256="))
        {
            let clean = hash.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn collect_tags(
    obj: &Map<String, Value>,
    source: AlertSource,
    title: &str,
    code_and_outcome: (Option<&str>, Option<&str>),
    pivots: &EntityPivots,
) -> Vec<String> {
    let (event_code, outcome) = code_and_outcome;
    let mut set = BTreeSet::new();
    set.insert(source.as_str().to_owned());

    if let Some(Value::Array(items)) = obj.get("tags") {
        for item in items {
            if let Some(s) = item.as_str() {
                let clean = s.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    set.insert(clean);
                }
            }
        }
    }

    if let Some(code) = event_code {
        set.insert(code.to_ascii_lowercase());
    }
    if let Some(out) = outcome {
        set.insert(out.to_owned());
    }

    let lower_title = title.to_ascii_lowercase();
    for keyword in [
        "brute",
        "password",
        "logon",
        "signin",
        "privilege",
        "escalation",
        "iam",
        "policy",
        "role",
        "powershell",
        "encoded",
        "execution",
        "process",
        "c2",
        "beacon",
        "exfiltration",
        "dns",
        "lateral",
        "mfa",
    ] {
        if lower_title.contains(keyword) {
            set.insert(keyword.to_owned());
        }
    }

    if let Some(cmd) = pivots.command_line.as_deref() {
        let lower_cmd = cmd.to_ascii_lowercase();
        if lower_cmd.contains("-enc") || lower_cmd.contains("encodedcommand") {
            set.insert("encoded_command".to_owned());
            set.insert("powershell".to_owned());
        }
        if lower_cmd.contains("curl") || lower_cmd.contains("invoke-webrequest") {
            set.insert("network_download".to_owned());
        }
    }

    set.into_iter().collect()
}

fn first_string(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = obj.get(*key) {
            match value {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && trimmed != "-" {
                        return Some(trimmed.to_owned());
                    }
                }
                Value::Number(num) => return Some(num.to_string()),
                Value::Bool(_) | Value::Null | Value::Array(_) | Value::Object(_) => {}
            }
        }
    }
    None
}

fn nested_string(obj: &Map<String, Value>, parent: &str, child: &str) -> Option<String> {
    let Value::Object(inner) = obj.get(parent)? else {
        return None;
    };
    first_string(inner, &[child])
}

fn first_u16(obj: &Map<String, Value>, keys: &[&str]) -> Option<u16> {
    for key in keys {
        if let Some(value) = obj.get(*key) {
            match value {
                Value::Number(num) => {
                    if let Some(port) = num.as_u64().and_then(|v| u16::try_from(v).ok()) {
                        return Some(port);
                    }
                }
                Value::String(s) => {
                    if let Ok(port) = s.trim().parse::<u16>() {
                        return Some(port);
                    }
                }
                Value::Bool(_) | Value::Null | Value::Array(_) | Value::Object(_) => {}
            }
        }
    }
    None
}
