//! Integration and end-to-end CLI tests for `aegis-ledger`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_ledger::error::AegisError;
use aegis_ledger::fusion::correlate_alerts;
use aegis_ledger::ingest::ingest_file;
use aegis_ledger::ledger::{read_ledger_entries, replay_bundle, verify_ledger};
use aegis_ledger::run_triage_pipeline;
use aegis_ledger::skills::{load_skills_dir, match_skills};
use aegis_ledger::triage::{TriageConfig, triage_incident};
use aegis_ledger::types::{
    AlertId, AlertSource, DecisionBundle, EntityPivots, LedgerStatus, NormalizedAlert, Severity,
    Sha256Digest, TriageMode, Verdict, WindowSeconds,
};
use chrono::{DateTime, Utc};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> anyhow::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("aegis-test-{prefix}-{pid}-{nanos}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            drop(err);
        }
    }
}

enum LedgerMutation {
    Payload,
    Seq,
    PrevHash,
    EntryHash,
    Timestamp,
    DropMiddle,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn make_alert(
    id_and_ts: (&str, &str),
    source: AlertSource,
    severity_and_title: (Severity, &str),
    pivots: EntityPivots,
) -> anyhow::Result<NormalizedAlert> {
    let (id, ts) = id_and_ts;
    let (severity, title) = severity_and_title;
    let timestamp: DateTime<Utc> = DateTime::parse_from_rfc3339(ts)?.with_timezone(&Utc);
    let raw_digest = Sha256Digest::from_bytes(format!("{id}-{ts}-{title}").as_bytes());
    Ok(NormalizedAlert {
        id: AlertId::try_from(id.to_owned())?,
        timestamp,
        source,
        severity,
        title: title.to_owned(),
        event_code: None,
        outcome: None,
        pivots,
        mitre_tactic: None,
        mitre_technique: None,
        tags: vec![source.as_str().to_owned()],
        raw_digest,
        attributes: BTreeMap::new(),
    })
}

#[test]
fn fusion_correlates_within_window_bridges_pivots_and_deduplicates_repeats() -> anyhow::Result<()> {
    let window = WindowSeconds::try_new(60)?;
    let a1 = make_alert(
        ("A1", "2026-12-10T10:00:00Z"),
        AlertSource::EntraId,
        (
            Severity::Medium,
            "Repeated failed Entra ID sign-in attempts",
        ),
        EntityPivots {
            src_ip: Some("198.51.100.10".to_owned()),
            user: None,
            ..EntityPivots::default()
        },
    )?;
    // Duplicate of A1 within 30s -> should be deduplicated
    let a2 = make_alert(
        ("A2", "2026-12-10T10:00:30Z"),
        AlertSource::EntraId,
        (
            Severity::Medium,
            "Repeated failed Entra ID sign-in attempts",
        ),
        EntityPivots {
            src_ip: Some("198.51.100.10".to_owned()),
            user: None,
            ..EntityPivots::default()
        },
    )?;
    // Different entity initially, shares user with A4
    let a3 = make_alert(
        ("A3", "2026-12-10T10:00:40Z"),
        AlertSource::Sysmon,
        (Severity::High, "Encoded PowerShell execution"),
        EntityPivots {
            user: Some("m.chen@example.invalid".to_owned()),
            host: Some("wkst-01".to_owned()),
            ..EntityPivots::default()
        },
    )?;
    // Bridges A1/A2 (src_ip) and A3 (user) at exactly +60s from A1 (and +20s from A3)
    let a4 = make_alert(
        ("A4", "2026-12-10T10:01:00Z"),
        AlertSource::CloudTrail,
        (Severity::High, "IAM AttachUserPolicy escalation"),
        EntityPivots {
            src_ip: Some("198.51.100.10".to_owned()),
            user: Some("m.chen@example.invalid".to_owned()),
            ..EntityPivots::default()
        },
    )?;
    // Outside window: 61s after last_seen (10:01:00 -> 10:02:01) even though same src_ip
    let a5 = make_alert(
        ("A5", "2026-12-10T10:02:01Z"),
        AlertSource::EntraId,
        (
            Severity::Medium,
            "Repeated failed Entra ID sign-in attempts",
        ),
        EntityPivots {
            src_ip: Some("198.51.100.10".to_owned()),
            ..EntityPivots::default()
        },
    )?;

    let incidents = correlate_alerts(&[a5, a3, a1, a4, a2], window)?;
    assert_eq!(
        incidents.len(),
        2,
        "expected 2 incidents across window boundary"
    );

    let primary = incidents
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing primary incident"))?;
    assert_eq!(primary.alerts.len(), 3);
    assert_eq!(primary.deduplicated_repeats, 1);
    assert_eq!(primary.total_events, 4);
    assert!(primary.tactics.len() >= 2);

    let secondary = incidents
        .get(1)
        .ok_or_else(|| anyhow::anyhow!("missing secondary incident"))?;
    assert_eq!(secondary.alerts.len(), 1);
    assert_eq!(secondary.total_events, 1);
    Ok(())
}

#[test]
fn ledger_verify_detects_tampering_across_all_critical_fields() -> anyhow::Result<()> {
    let tmp = TempDirGuard::new("tamper")?;
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills = repo_root().join("skills");
    let config = TriageConfig::load(
        TriageMode::Offline,
        Duration::from_secs(5),
        None,
        None,
        None,
    )?;

    let artifacts = run_triage_pipeline(
        &input,
        &skills,
        tmp.path(),
        WindowSeconds::try_new(900)?,
        &config,
    )?;

    let valid = verify_ledger(&artifacts.ledger_path)?;
    assert!(matches!(valid, LedgerStatus::Valid { entries: 5, .. }));

    let original_entries = read_ledger_entries(&artifacts.ledger_path)?;
    assert_eq!(original_entries.len(), 5);

    for (case_idx, mutation) in [
        LedgerMutation::Payload,
        LedgerMutation::Seq,
        LedgerMutation::PrevHash,
        LedgerMutation::EntryHash,
        LedgerMutation::Timestamp,
        LedgerMutation::DropMiddle,
    ]
    .into_iter()
    .enumerate()
    {
        let mut entries = original_entries.clone();
        match mutation {
            LedgerMutation::Payload => {
                if let Some(entry) = entries.get_mut(2) {
                    entry.payload = serde_json::json!({ "tampered": true });
                }
            }
            LedgerMutation::Seq => {
                if let Some(entry) = entries.get_mut(1) {
                    entry.seq = 99;
                }
            }
            LedgerMutation::PrevHash => {
                if let Some(entry) = entries.get_mut(2) {
                    entry.prev_hash = Sha256Digest::genesis();
                }
            }
            LedgerMutation::EntryHash => {
                if let Some(entry) = entries.get_mut(3) {
                    entry.entry_hash = Sha256Digest::from_bytes(b"forged");
                }
            }
            LedgerMutation::Timestamp => {
                if let Some(entry) = entries.get_mut(1) {
                    entry.timestamp += chrono::Duration::seconds(1);
                }
            }
            LedgerMutation::DropMiddle => {
                entries.remove(2);
            }
        }

        let tampered_path = tmp.path().join(format!("tampered-{case_idx}.jsonl"));
        let mut content = String::new();
        for entry in &entries {
            content.push_str(&serde_json::to_string(entry)?);
            content.push('\n');
        }
        fs::write(&tampered_path, content)?;

        let status = verify_ledger(&tampered_path)?;
        assert!(
            matches!(status, LedgerStatus::Tampered { .. }),
            "tamper mutation {case_idx} must be detected"
        );
    }

    Ok(())
}

#[test]
fn offline_replay_verifies_determinism_and_rejects_bundle_drift() -> anyhow::Result<()> {
    let tmp = TempDirGuard::new("replay")?;
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills = repo_root().join("skills");
    let config = TriageConfig::load(
        TriageMode::Offline,
        Duration::from_secs(5),
        None,
        None,
        None,
    )?;

    let artifacts = run_triage_pipeline(
        &input,
        &skills,
        tmp.path(),
        WindowSeconds::try_new(900)?,
        &config,
    )?;

    let report = replay_bundle(&artifacts.ledger_path, &artifacts.bundle_path, &skills)?;
    assert!(report.verified);
    assert_eq!(report.deterministic_steps_checked, 4);
    assert_eq!(report.incidents_reproduced, 2);
    assert_eq!(report.recorded_mode, TriageMode::Offline);

    let bundle_raw = fs::read_to_string(&artifacts.bundle_path)?;
    let mut bundle: DecisionBundle = serde_json::from_str(&bundle_raw)?;
    bundle.window_seconds = WindowSeconds::try_new(10)?;
    let drifted_bundle_path = tmp.path().join("drifted_bundle.json");
    fs::write(&drifted_bundle_path, serde_json::to_string_pretty(&bundle)?)?;

    let err = replay_bundle(&artifacts.ledger_path, &drifted_bundle_path, &skills)
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected replay mismatch on drifted window"))?;
    assert!(matches!(err, AegisError::ReplayMismatch { .. }));

    Ok(())
}

#[test]
fn skill_packs_load_and_interpolate_incident_pivots() -> anyhow::Result<()> {
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills_dir = repo_root().join("skills");

    let runbooks = load_skills_dir(&skills_dir)?;
    assert_eq!(runbooks.len(), 4);

    let ingested = ingest_file(&input)?;
    let incidents = correlate_alerts(&ingested.alerts, WindowSeconds::try_new(900)?)?;
    assert_eq!(incidents.len(), 2);

    let multi_stage = incidents
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing multi-stage incident"))?;
    let matched = match_skills(multi_stage, &runbooks);
    assert_eq!(matched.len(), 4);

    let ids: Vec<&str> = matched.iter().map(|m| m.skill_id.as_str()).collect();
    assert!(ids.contains(&"soc-cred-brute-force"));
    assert!(ids.contains(&"soc-cloud-iam-privesc"));
    assert!(ids.contains(&"soc-suspicious-process-exec"));
    assert!(ids.contains(&"soc-c2-beaconing-exfil"));

    let top = matched
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing top matched skill"))?;
    let kql = top
        .kql_query
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("expected interpolated KQL query"))?;
    assert!(!kql.contains("{user}"));
    assert!(!kql.contains("{src_ip}"));

    Ok(())
}

fn spawn_fake_http_once(
    status_line: &str,
    body: &str,
    delay: Duration,
) -> anyhow::Result<(String, thread::JoinHandle<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let status = status_line.to_owned();
    let payload = body.to_owned();

    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return String::new();
        };

        let mut req_headers = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            let mut content_length = 0_usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some(val) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = val.trim().parse::<usize>().unwrap_or(0);
                }
                req_headers.push_str(&line);
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            if content_length > 0 {
                let mut body_buf = vec![0_u8; content_length];
                if let Err(err) = reader.read_exact(&mut body_buf) {
                    drop(err);
                    return req_headers;
                }
            }
        }

        if !delay.is_zero() {
            thread::sleep(delay);
        }

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        if let Err(err) = stream.write_all(resp.as_bytes()) {
            drop(err);
            return req_headers;
        }
        if let Err(err) = stream.flush() {
            drop(err);
        }
        req_headers
    });

    Ok((format!("http://{addr}"), handle))
}

#[test]
fn wire_level_http_providers_parse_structured_verdicts() -> anyhow::Result<()> {
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills_dir = repo_root().join("skills");
    let ingested = ingest_file(&input)?;
    let incidents = correlate_alerts(&ingested.alerts, WindowSeconds::try_new(900)?)?;
    let runbooks = load_skills_dir(&skills_dir)?;
    let incident = incidents
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing incident"))?;
    let matched = match_skills(incident, &runbooks);

    // 1. Ollama wire-level success
    let ollama_body = serde_json::json!({
        "message": {
            "content": serde_json::json!({
                "verdict": "true_positive",
                "confidence": 92,
                "summary": "Confirmed multi-stage intrusion via Ollama",
                "evidence_highlights": ["Entra spray -> IAM privesc"],
                "recommended_actions": ["Revoke active session"]
            }).to_string()
        }
    })
    .to_string();
    let (ollama_url, ollama_handle) = spawn_fake_http_once("200 OK", &ollama_body, Duration::ZERO)?;
    let mut cfg = TriageConfig::load(
        TriageMode::Ollama,
        Duration::from_secs(3),
        None,
        Some("qwen3.5:2b"),
        Some(&ollama_url),
    )?;
    let decision = triage_incident(incident, &matched, &cfg);
    let captured_req = ollama_handle
        .join()
        .map_err(|_| anyhow::anyhow!("ollama server thread panicked"))?;
    assert!(captured_req.starts_with("POST /api/chat "));
    assert_eq!(decision.provenance.executed_mode, TriageMode::Ollama);
    assert_eq!(decision.verdict, Verdict::TruePositive);
    assert_eq!(decision.confidence, 92);
    assert!(decision.provenance.fallback_reason.is_none());

    // 2. OpenAI-compatible wire-level success
    let openai_body = serde_json::json!({
        "choices": [{
            "message": {
                "content": serde_json::json!({
                    "verdict": "suspicious",
                    "confidence": 77,
                    "summary": "OpenAI-compat triage output",
                    "evidence_highlights": ["PowerShell -enc"],
                    "recommended_actions": ["Isolate host"]
                }).to_string()
            }
        }]
    })
    .to_string();
    let (openai_url, openai_handle) = spawn_fake_http_once("200 OK", &openai_body, Duration::ZERO)?;
    cfg.mode = TriageMode::OpenAiCompat;
    cfg.openai_compat_base_url = Some(format!("{openai_url}/v1"));
    cfg.openai_compat_api_key = Some("test-openai-token".to_owned());
    let decision = triage_incident(incident, &matched, &cfg);
    let captured_req = openai_handle
        .join()
        .map_err(|_| anyhow::anyhow!("openai server thread panicked"))?;
    assert!(captured_req.starts_with("POST /v1/chat/completions "));
    assert!(captured_req.contains("Authorization: Bearer test-openai-token"));
    assert_eq!(decision.provenance.executed_mode, TriageMode::OpenAiCompat);
    assert_eq!(decision.verdict, Verdict::Suspicious);
    assert_eq!(decision.confidence, 77);

    // 3. Gemini wire-level success
    let gemini_body = serde_json::json!({
        "candidates": [{
            "content": {
                "parts": [{
                    "text": serde_json::json!({
                        "verdict": "true_positive",
                        "confidence": 88,
                        "summary": "Gemini verified incident",
                        "evidence_highlights": ["C2 beacon"],
                        "recommended_actions": ["Block C2"]
                    }).to_string()
                }]
            }
        }]
    })
    .to_string();
    let (gemini_url, gemini_handle) = spawn_fake_http_once("200 OK", &gemini_body, Duration::ZERO)?;
    cfg.mode = TriageMode::Gemini;
    cfg.gemini_base_url = gemini_url;
    cfg.gemini_api_key = Some("test-gemini-key".to_owned());
    let decision = triage_incident(incident, &matched, &cfg);
    let captured_req = gemini_handle
        .join()
        .map_err(|_| anyhow::anyhow!("gemini server thread panicked"))?;
    assert!(captured_req.contains("x-goog-api-key: test-gemini-key"));
    assert_eq!(decision.provenance.executed_mode, TriageMode::Gemini);
    assert_eq!(decision.verdict, Verdict::TruePositive);
    assert_eq!(decision.confidence, 88);

    Ok(())
}

#[test]
fn provider_http_errors_and_timeouts_record_deterministic_fallback_in_ledger() -> anyhow::Result<()>
{
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills_dir = repo_root().join("skills");
    let ingested = ingest_file(&input)?;
    let incidents = correlate_alerts(&ingested.alerts, WindowSeconds::try_new(900)?)?;
    let runbooks = load_skills_dir(&skills_dir)?;
    let incident = incidents
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing incident"))?;
    let matched = match_skills(incident, &runbooks);

    // 1. HTTP 500 fallback
    let (err_url, err_handle) = spawn_fake_http_once(
        "500 Internal Server Error",
        "{\"error\":\"boom\"}",
        Duration::ZERO,
    )?;
    let err_cfg = TriageConfig::load(
        TriageMode::Ollama,
        Duration::from_millis(400),
        None,
        Some("qwen3.5:2b"),
        Some(&err_url),
    )?;
    let fallback_decision = triage_incident(incident, &matched, &err_cfg);
    err_handle
        .join()
        .map_err(|_| anyhow::anyhow!("error server thread panicked"))?;
    assert_eq!(
        fallback_decision.provenance.requested_mode,
        TriageMode::Ollama
    );
    assert_eq!(
        fallback_decision.provenance.executed_mode,
        TriageMode::Offline
    );
    let reason = fallback_decision
        .provenance
        .fallback_reason
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("expected fallback_reason on HTTP 500"))?;
    assert!(
        reason.contains("500"),
        "unexpected fallback reason: {reason}"
    );

    // 2. Timeout fallback
    let (slow_url, slow_handle) = spawn_fake_http_once("200 OK", "{}", Duration::from_millis(600))?;
    let timeout_cfg = TriageConfig::load(
        TriageMode::Ollama,
        Duration::from_millis(120),
        None,
        Some("qwen3.5:2b"),
        Some(&slow_url),
    )?;
    let timeout_decision = triage_incident(incident, &matched, &timeout_cfg);
    slow_handle
        .join()
        .map_err(|_| anyhow::anyhow!("slow server thread panicked"))?;
    assert_eq!(
        timeout_decision.provenance.executed_mode,
        TriageMode::Offline
    );
    assert!(timeout_decision.provenance.fallback_reason.is_some());

    // 3. Full pipeline records fallback provenance inside ledger.jsonl when unreachable
    let tmp = TempDirGuard::new("fallback-ledger")?;
    let unreachable_port = {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.local_addr()?.port()
    };
    let unreachable_cfg = TriageConfig::load(
        TriageMode::Ollama,
        Duration::from_millis(250),
        None,
        Some("qwen3.5:2b"),
        Some(&format!("http://127.0.0.1:{unreachable_port}")),
    )?;
    let artifacts = run_triage_pipeline(
        &input,
        &skills_dir,
        tmp.path(),
        WindowSeconds::try_new(900)?,
        &unreachable_cfg,
    )?;
    assert!(matches!(
        verify_ledger(&artifacts.ledger_path)?,
        LedgerStatus::Valid { entries: 5, .. }
    ));
    let ledger_text = fs::read_to_string(&artifacts.ledger_path)?;
    assert!(ledger_text.contains("fallback_reason"));

    Ok(())
}

#[test]
fn cli_binary_executes_triage_verify_replay_and_skills_end_to_end() -> anyhow::Result<()> {
    let bin = env!("CARGO_BIN_EXE_aegis-ledger");
    let tmp = TempDirGuard::new("cli-e2e")?;
    let input = repo_root().join("examples").join("sample_alerts.jsonl");
    let skills = repo_root().join("skills");

    // 1. skills subcommand
    let skills_out = Command::new(bin)
        .args(["skills", "--skills-dir"])
        .arg(&skills)
        .args(["--format", "json"])
        .output()?;
    assert!(skills_out.status.success(), "skills command failed");
    let parsed_skills: serde_json::Value = serde_json::from_slice(&skills_out.stdout)?;
    assert_eq!(parsed_skills.as_array().map(Vec::len), Some(4));

    // 2. triage subcommand (offline)
    let triage_out = Command::new(bin)
        .args(["triage", "--input"])
        .arg(&input)
        .args(["--mode", "offline", "--skills-dir"])
        .arg(&skills)
        .args(["--out-dir"])
        .arg(tmp.path())
        .output()?;
    assert!(
        triage_out.status.success(),
        "triage command failed: {}",
        String::from_utf8_lossy(&triage_out.stderr)
    );

    let ledger_path = tmp.path().join("ledger.jsonl");
    let bundle_path = tmp.path().join("bundle.json");
    let report_path = tmp.path().join("report.md");
    assert!(ledger_path.is_file());
    assert!(bundle_path.is_file());
    assert!(report_path.is_file());

    // 3. verify subcommand (valid)
    let verify_out = Command::new(bin)
        .args(["verify", "--ledger"])
        .arg(&ledger_path)
        .output()?;
    assert!(verify_out.status.success(), "verify command failed");
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("VALID:"));

    // 4. replay subcommand
    let replay_out = Command::new(bin)
        .args(["replay", "--ledger"])
        .arg(&ledger_path)
        .args(["--bundle"])
        .arg(&bundle_path)
        .args(["--skills-dir"])
        .arg(&skills)
        .output()?;
    assert!(replay_out.status.success(), "replay command failed");
    assert!(String::from_utf8_lossy(&replay_out.stdout).contains("REPLAY VERIFIED:"));

    // 5. verify error-path when ledger is tampered
    let raw = fs::read_to_string(&ledger_path)?;
    let tampered = raw.replacen("\"alert_count\":8", "\"alert_count\":9", 1);
    assert_ne!(tampered, raw, "fixture must contain alert_count:8");
    fs::write(&ledger_path, tampered)?;

    let tampered_verify = Command::new(bin)
        .args(["verify", "--ledger"])
        .arg(&ledger_path)
        .output()?;
    assert!(
        !tampered_verify.status.success(),
        "verify must fail on tampered ledger"
    );
    assert!(String::from_utf8_lossy(&tampered_verify.stdout).contains("TAMPERED"));

    Ok(())
}
