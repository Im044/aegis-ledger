//! SOC L2 triage decision engine with deterministic offline evaluation and optional LLM providers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::AegisError;
use crate::types::{
    CorrelatedIncident, MatchedSkill, ProviderProvenance, Severity, TriageDecision, TriageMode,
    Verdict,
};

const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
const DEFAULT_OLLAMA_MODEL: &str = "qwen3.5:2b";
const DEFAULT_GEMINI_URL: &str = "https://generativelanguage.googleapis.com";
const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";
const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";

/// Runtime provider configuration resolved from CLI overrides, process environment, and optional `.env`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageConfig {
    /// Requested triage execution mode.
    pub mode: TriageMode,
    /// Bounded HTTP timeout for external or local LLM providers.
    pub timeout: Duration,
    /// Ollama base URL (e.g. `http://127.0.0.1:11434`).
    pub ollama_base_url: String,
    /// Ollama model name (default `qwen3.5:2b`).
    pub ollama_model: String,
    /// Optional Gemini API key (`GEMINI_API_KEY`).
    pub gemini_api_key: Option<String>,
    /// Gemini model identifier.
    pub gemini_model: String,
    /// Gemini API base URL.
    pub gemini_base_url: String,
    /// Optional `OpenAI`-compatible base URL (`OPENAI_COMPAT_BASE_URL`).
    pub openai_compat_base_url: Option<String>,
    /// Optional `OpenAI`-compatible API key (`OPENAI_COMPAT_API_KEY`).
    pub openai_compat_api_key: Option<String>,
    /// `OpenAI`-compatible model name (`OPENAI_COMPAT_MODEL`).
    pub openai_compat_model: String,
}

impl TriageConfig {
    /// Resolve provider configuration from process env + optional `.env` file without mutating global env.
    ///
    /// # Errors
    /// Returns [`AegisError::Io`] if an explicitly requested `--env-file` cannot be read, or
    /// [`AegisError::Parse`] if the `.env` syntax is invalid.
    pub fn load(
        mode: TriageMode,
        timeout: Duration,
        env_file: Option<&Path>,
        model_override: Option<&str>,
        base_url_override: Option<&str>,
    ) -> Result<Self, AegisError> {
        let dotenv_map = if let Some(path) = env_file {
            parse_env_file(path)?
        } else {
            let default_path = Path::new(".env");
            if default_path.is_file() {
                parse_env_file(default_path)?
            } else {
                BTreeMap::new()
            }
        };

        let resolve = |key: &str| -> Option<String> {
            std::env::var(key)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    dotenv_map
                        .get(key)
                        .cloned()
                        .filter(|v| !v.trim().is_empty())
                })
        };

        let mut ollama_base_url =
            resolve("OLLAMA_BASE_URL").unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_owned());
        let mut ollama_model =
            resolve("OLLAMA_MODEL").unwrap_or_else(|| DEFAULT_OLLAMA_MODEL.to_owned());
        let gemini_api_key = resolve("GEMINI_API_KEY");
        let mut gemini_model =
            resolve("GEMINI_MODEL").unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_owned());
        let mut gemini_base_url =
            resolve("GEMINI_BASE_URL").unwrap_or_else(|| DEFAULT_GEMINI_URL.to_owned());
        let mut openai_compat_base_url = resolve("OPENAI_COMPAT_BASE_URL");
        let openai_compat_api_key = resolve("OPENAI_COMPAT_API_KEY");
        let mut openai_compat_model =
            resolve("OPENAI_COMPAT_MODEL").unwrap_or_else(|| DEFAULT_OPENAI_MODEL.to_owned());

        if let Some(model) = model_override.filter(|m| !m.trim().is_empty()) {
            match mode {
                TriageMode::Offline => {}
                TriageMode::Ollama => model.trim().clone_into(&mut ollama_model),
                TriageMode::Gemini => model.trim().clone_into(&mut gemini_model),
                TriageMode::OpenAiCompat => model.trim().clone_into(&mut openai_compat_model),
            }
        }

        if let Some(url) = base_url_override.filter(|u| !u.trim().is_empty()) {
            match mode {
                TriageMode::Offline => {}
                TriageMode::Ollama => url.trim().clone_into(&mut ollama_base_url),
                TriageMode::Gemini => url.trim().clone_into(&mut gemini_base_url),
                TriageMode::OpenAiCompat => openai_compat_base_url = Some(url.trim().to_owned()),
            }
        }

        Ok(Self {
            mode,
            timeout,
            ollama_base_url,
            ollama_model,
            gemini_api_key,
            gemini_model,
            gemini_base_url,
            openai_compat_base_url,
            openai_compat_api_key,
            openai_compat_model,
        })
    }
}

/// Evaluate a correlated incident according to [`TriageConfig`], falling back cleanly to
/// deterministic offline triage whenever a remote or local LLM provider fails.
pub fn triage_incident(
    incident: &CorrelatedIncident,
    matched_skills: &[MatchedSkill],
    config: &TriageConfig,
) -> TriageDecision {
    match config.mode {
        TriageMode::Offline => {
            triage_offline(incident, matched_skills, TriageMode::Offline, None, None)
        }
        TriageMode::Ollama => match invoke_ollama(incident, matched_skills, config) {
            Ok(decision) => decision,
            Err(err) => triage_offline(
                incident,
                matched_skills,
                TriageMode::Ollama,
                Some(config.ollama_model.clone()),
                Some(err.to_string()),
            ),
        },
        TriageMode::Gemini => match invoke_gemini(incident, matched_skills, config) {
            Ok(decision) => decision,
            Err(err) => triage_offline(
                incident,
                matched_skills,
                TriageMode::Gemini,
                Some(config.gemini_model.clone()),
                Some(err.to_string()),
            ),
        },
        TriageMode::OpenAiCompat => match invoke_openai_compat(incident, matched_skills, config) {
            Ok(decision) => decision,
            Err(err) => triage_offline(
                incident,
                matched_skills,
                TriageMode::OpenAiCompat,
                Some(config.openai_compat_model.clone()),
                Some(err.to_string()),
            ),
        },
    }
}

/// Pure deterministic offline SOC L2 triage decision engine with zero network calls.
pub fn triage_offline(
    incident: &CorrelatedIncident,
    matched_skills: &[MatchedSkill],
    requested_mode: TriageMode,
    attempted_model: Option<String>,
    fallback_reason: Option<String>,
) -> TriageDecision {
    let verdict = if incident.risk_score >= 75
        || (incident.tactics.len() >= 2 && incident.severity >= Severity::High)
        || (incident.sources.len() >= 3 && incident.risk_score >= 60)
    {
        Verdict::TruePositive
    } else if incident.risk_score >= 40 || incident.severity >= Severity::Medium {
        Verdict::Suspicious
    } else if incident.deduplicated_repeats > 0 && incident.tactics.len() <= 1 {
        Verdict::FalsePositive
    } else {
        Verdict::BenignPositive
    };

    let raw_conf: usize = 55_usize
        .saturating_add(usize::from(incident.risk_score) / 3)
        .saturating_add(incident.sources.len().saturating_sub(1).saturating_mul(5))
        .min(98);
    let confidence = u8::try_from(raw_conf).unwrap_or(95);

    let evidence_highlights = build_evidence_highlights(incident);
    let recommended_actions = build_recommended_actions(matched_skills, verdict);

    let summary = format!(
        "[{}] Incident {} classified as {} (risk {}/100, confidence {}%). Correlated {} alert(s) across {} source(s) covering {} tactic(s).",
        if fallback_reason.is_some() {
            "Deterministic Fallback"
        } else {
            "Deterministic Offline"
        },
        incident.id,
        verdict,
        incident.risk_score,
        confidence,
        incident.alerts.len(),
        incident.sources.len(),
        incident.tactics.len()
    );

    let provider_name = if fallback_reason.is_some() {
        "deterministic-rules (fallback)".to_owned()
    } else {
        "deterministic-rules".to_owned()
    };

    TriageDecision {
        incident_id: incident.id.clone(),
        verdict,
        confidence,
        summary,
        evidence_highlights,
        recommended_actions,
        provenance: ProviderProvenance {
            requested_mode,
            executed_mode: TriageMode::Offline,
            provider_name,
            model: attempted_model,
            fallback_reason,
        },
    }
}

fn build_evidence_highlights(incident: &CorrelatedIncident) -> Vec<String> {
    let mut highlights = vec![
        format!(
            "Composite risk score {}/100 ({}) across {} unique alerts ({} total events, {} deduplicated repeats).",
            incident.risk_score,
            incident.severity,
            incident.alerts.len(),
            incident.total_events,
            incident.deduplicated_repeats
        ),
        format!(
            "Observed telemetry sources: {}.",
            incident
                .sources
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];
    if !incident.tactics.is_empty() {
        highlights.push(format!(
            "MITRE ATT&CK chain: {} [techniques: {}].",
            incident.tactics.join(" -> "),
            if incident.techniques.is_empty() {
                "none".to_owned()
            } else {
                incident.techniques.join(", ")
            }
        ));
    }
    if !incident.src_ips.is_empty() || !incident.hosts.is_empty() || !incident.users.is_empty() {
        highlights.push(format!(
            "Correlated pivots: src_ips=[{}], hosts=[{}], users=[{}].",
            incident.src_ips.join(", "),
            incident.hosts.join(", "),
            incident.users.join(", ")
        ));
    }
    highlights
}

fn build_recommended_actions(matched_skills: &[MatchedSkill], verdict: Verdict) -> Vec<String> {
    let mut action_set = BTreeSet::new();
    let mut actions = Vec::new();
    for skill in matched_skills {
        for action in &skill.containment_actions {
            if action_set.insert(action.clone()) {
                actions.push(action.clone());
            }
        }
    }

    if actions.is_empty() {
        match verdict {
            Verdict::TruePositive => {
                actions.push(
                    "Isolate affected host(s), revoke active sessions/tokens, and block malicious source IP(s)."
                        .to_owned(),
                );
                actions.push(
                    "Escalate to Incident Response (L3) with full ledger bundle and volatile triage artifacts."
                        .to_owned(),
                );
            }
            Verdict::Suspicious => {
                actions.push(
                    "Execute matched KQL/Splunk/OSQuery pivot queries to validate user/host intent."
                        .to_owned(),
                );
                actions.push(
                    "Verify change tickets or administrative maintenance windows before containment."
                        .to_owned(),
                );
            }
            Verdict::BenignPositive | Verdict::FalsePositive => {
                actions.push(
                    "Document authorization evidence and tune detection threshold if repetitive noise persists."
                        .to_owned(),
                );
            }
        }
    }
    actions
}

#[derive(Debug, Deserialize, Serialize)]
struct LlmTriagePayload {
    verdict: String,
    confidence: u8,
    summary: String,
    #[serde(default)]
    evidence_highlights: Vec<String>,
    #[serde(default)]
    recommended_actions: Vec<String>,
}

fn invoke_ollama(
    incident: &CorrelatedIncident,
    matched_skills: &[MatchedSkill],
    config: &TriageConfig,
) -> Result<TriageDecision, AegisError> {
    let base = config.ollama_base_url.trim_end_matches('/');
    let url = format!("{base}/api/chat");
    let prompt = build_triage_prompt(incident, matched_skills);

    let agent = ureq::AgentBuilder::new().timeout(config.timeout).build();
    let body = json!({
        "model": config.ollama_model,
        "stream": false,
        "format": "json",
        "messages": [
            {
                "role": "system",
                "content": "You are a SOC L2 analyst. Respond strictly in JSON with keys: verdict (true_positive|suspicious|benign_positive|false_positive), confidence (0-100), summary, evidence_highlights (array of strings), recommended_actions (array of strings)."
            },
            {
                "role": "user",
                "content": prompt
            }
        ]
    });

    let response = agent
        .post(&url)
        .send_json(body)
        .map_err(|err| map_ureq_error("ollama", err))?;

    let json_val: Value = response.into_json().map_err(|err| AegisError::Provider {
        provider: "ollama",
        message: format!("invalid JSON envelope from Ollama: {err}"),
    })?;

    let content = json_val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| AegisError::Provider {
            provider: "ollama",
            message: "missing `message.content` in Ollama response".to_owned(),
        })?;

    parse_llm_decision(
        "ollama",
        TriageMode::Ollama,
        &config.ollama_model,
        incident,
        content,
    )
}

fn invoke_gemini(
    incident: &CorrelatedIncident,
    matched_skills: &[MatchedSkill],
    config: &TriageConfig,
) -> Result<TriageDecision, AegisError> {
    let api_key = config
        .gemini_api_key
        .as_deref()
        .ok_or_else(|| AegisError::Provider {
            provider: "gemini",
            message: "GEMINI_API_KEY is not set".to_owned(),
        })?;

    let base = config.gemini_base_url.trim_end_matches('/');
    let url = format!(
        "{base}/v1beta/models/{}:generateContent",
        config.gemini_model
    );
    let prompt = build_triage_prompt(incident, matched_skills);

    let agent = ureq::AgentBuilder::new().timeout(config.timeout).build();
    let body = json!({
        "contents": [{
            "parts": [{
                "text": format!(
                    "You are a SOC L2 analyst. Respond strictly with valid JSON containing keys: verdict (true_positive|suspicious|benign_positive|false_positive), confidence (0-100), summary, evidence_highlights (string[]), recommended_actions (string[]).\n\n{prompt}"
                )
            }]
        }],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.1
        }
    });

    let response = agent
        .post(&url)
        .set("x-goog-api-key", api_key)
        .send_json(body)
        .map_err(|err| map_ureq_error("gemini", err))?;

    let json_val: Value = response.into_json().map_err(|err| AegisError::Provider {
        provider: "gemini",
        message: format!("invalid JSON envelope from Gemini: {err}"),
    })?;

    let content = json_val
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|cand| cand.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(Value::as_array)
        .and_then(|parts| parts.first())
        .and_then(|p| p.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| AegisError::Provider {
            provider: "gemini",
            message: "missing candidate text in Gemini response".to_owned(),
        })?;

    parse_llm_decision(
        "gemini",
        TriageMode::Gemini,
        &config.gemini_model,
        incident,
        content,
    )
}

fn invoke_openai_compat(
    incident: &CorrelatedIncident,
    matched_skills: &[MatchedSkill],
    config: &TriageConfig,
) -> Result<TriageDecision, AegisError> {
    let base_url =
        config
            .openai_compat_base_url
            .as_deref()
            .ok_or_else(|| AegisError::Provider {
                provider: "openai-compat",
                message: "OPENAI_COMPAT_BASE_URL is not set".to_owned(),
            })?;
    let api_key = config
        .openai_compat_api_key
        .as_deref()
        .ok_or_else(|| AegisError::Provider {
            provider: "openai-compat",
            message: "OPENAI_COMPAT_API_KEY is not set".to_owned(),
        })?;

    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/chat/completions");
    let prompt = build_triage_prompt(incident, matched_skills);

    let agent = ureq::AgentBuilder::new().timeout(config.timeout).build();
    let body = json!({
        "model": config.openai_compat_model,
        "temperature": 0.1,
        "response_format": { "type": "json_object" },
        "messages": [
            {
                "role": "system",
                "content": "You are a SOC L2 analyst. Respond strictly in JSON with keys: verdict (true_positive|suspicious|benign_positive|false_positive), confidence (0-100), summary, evidence_highlights (array of strings), recommended_actions (array of strings)."
            },
            {
                "role": "user",
                "content": prompt
            }
        ]
    });

    let response = agent
        .post(&url)
        .set("Authorization", &format!("Bearer {api_key}"))
        .send_json(body)
        .map_err(|err| map_ureq_error("openai-compat", err))?;

    let json_val: Value = response.into_json().map_err(|err| AegisError::Provider {
        provider: "openai-compat",
        message: format!("invalid JSON envelope from OpenAI-compatible provider: {err}"),
    })?;

    let content = json_val
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| AegisError::Provider {
            provider: "openai-compat",
            message: "missing `choices[0].message.content` in response".to_owned(),
        })?;

    parse_llm_decision(
        "openai-compat",
        TriageMode::OpenAiCompat,
        &config.openai_compat_model,
        incident,
        content,
    )
}

fn parse_llm_decision(
    provider_name: &'static str,
    mode: TriageMode,
    model: &str,
    incident: &CorrelatedIncident,
    raw_content: &str,
) -> Result<TriageDecision, AegisError> {
    let cleaned = strip_json_fence(raw_content);
    let parsed: LlmTriagePayload =
        serde_json::from_str(cleaned).map_err(|err| AegisError::Provider {
            provider: provider_name,
            message: format!("invalid structured JSON decision: {err}"),
        })?;

    let verdict = Verdict::from_str(&parsed.verdict).map_err(|err| AegisError::Provider {
        provider: provider_name,
        message: err.to_string(),
    })?;

    if parsed.summary.trim().is_empty() {
        return Err(AegisError::Provider {
            provider: provider_name,
            message: "empty `summary` field in structured decision".to_owned(),
        });
    }

    Ok(TriageDecision {
        incident_id: incident.id.clone(),
        verdict,
        confidence: parsed.confidence.min(100),
        summary: parsed.summary.trim().to_owned(),
        evidence_highlights: parsed.evidence_highlights,
        recommended_actions: parsed.recommended_actions,
        provenance: ProviderProvenance {
            requested_mode: mode,
            executed_mode: mode,
            provider_name: provider_name.to_owned(),
            model: Some(model.to_owned()),
            fallback_reason: None,
        },
    })
}

fn strip_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        && let Some(inner) = rest.strip_suffix("```")
    {
        return inner.trim();
    }
    trimmed
}

fn build_triage_prompt(incident: &CorrelatedIncident, matched_skills: &[MatchedSkill]) -> String {
    let skill_names: Vec<&str> = matched_skills
        .iter()
        .map(|s| s.skill_name.as_str())
        .collect();
    let payload = json!({
        "incident_id": incident.id,
        "title": incident.title,
        "risk_score": incident.risk_score,
        "severity": incident.severity,
        "tactics": incident.tactics,
        "techniques": incident.techniques,
        "sources": incident.sources,
        "src_ips": incident.src_ips,
        "hosts": incident.hosts,
        "users": incident.users,
        "process_hashes": incident.process_hashes,
        "total_events": incident.total_events,
        "deduplicated_repeats": incident.deduplicated_repeats,
        "matched_skills": skill_names,
        "sample_alerts": incident.alerts.iter().take(6).map(|a| json!({
            "id": a.id,
            "timestamp": a.timestamp,
            "source": a.source,
            "severity": a.severity,
            "title": a.title,
            "event_code": a.event_code,
            "outcome": a.outcome,
        })).collect::<Vec<_>>()
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

fn map_ureq_error(provider: &'static str, err: ureq::Error) -> AegisError {
    match err {
        ureq::Error::Status(code, response) => AegisError::Provider {
            provider,
            message: format!("HTTP {code} ({})", response.status_text()),
        },
        ureq::Error::Transport(transport) => AegisError::Provider {
            provider,
            message: format!("transport failure: {transport}"),
        },
    }
}

fn parse_env_file(path: &Path) -> Result<BTreeMap<String, String>, AegisError> {
    let content = fs::read_to_string(path).map_err(|err| AegisError::io(path, err))?;
    let mut map = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((key, raw_val)) = cleaned.split_once('=') else {
            return Err(AegisError::parse(
                format!("{}:line {}", path.display(), idx.saturating_add(1)),
                "expected KEY=VALUE in env file",
            ));
        };
        let k = key.trim();
        let v = strip_wrapping_quotes(raw_val.trim());
        if !k.is_empty() {
            map.insert(k.to_owned(), v);
        }
    }
    Ok(map)
}

fn strip_wrapping_quotes(s: &str) -> String {
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return inner.to_owned();
    }
    s.to_owned()
}
