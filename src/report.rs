//! Markdown SOC L2 incident report and portable JSON bundle emission.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::AegisError;
use crate::types::{CorrelatedIncident, DecisionBundle, MatchedSkill, TriageDecision};

/// Render a structured Markdown SOC L2 incident report from a completed [`DecisionBundle`].
pub fn render_markdown_report(bundle: &DecisionBundle) -> String {
    let mut out = String::new();
    append_header(&mut out, bundle);
    append_executive_summary(&mut out, bundle);

    for incident in &bundle.incidents {
        append_incident_details(&mut out, incident);
        if let Some(decision) = bundle.decisions.get(&incident.id) {
            append_decision_section(&mut out, decision);
        }
        if let Some(skills) = bundle.matched_skills.get(&incident.id)
            && !skills.is_empty()
        {
            append_skills_section(&mut out, skills);
        }
    }

    out
}

/// Write `report.md` and `bundle.json` atomically to `out_dir`.
///
/// # Errors
/// Returns [`AegisError::Io`] or [`AegisError::Parse`] if directory creation, serialization, or
/// file writes fail.
pub fn write_report_and_bundle(
    out_dir: &Path,
    report_md: &str,
    bundle: &DecisionBundle,
) -> Result<(PathBuf, PathBuf), AegisError> {
    fs::create_dir_all(out_dir).map_err(|err| AegisError::io(out_dir, err))?;

    let report_path = out_dir.join("report.md");
    fs::write(&report_path, report_md).map_err(|err| AegisError::io(&report_path, err))?;

    let bundle_path = out_dir.join("bundle.json");
    let bundle_json = serde_json::to_string_pretty(bundle)
        .map_err(|err| AegisError::parse("bundle_json", err.to_string()))?;
    fs::write(&bundle_path, format!("{bundle_json}\n"))
        .map_err(|err| AegisError::io(&bundle_path, err))?;

    Ok((report_path, bundle_path))
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

fn push_fmt_line(out: &mut String, args: std::fmt::Arguments<'_>) {
    if out.write_fmt(args).is_ok() {
        out.push('\n');
    }
}

fn append_header(out: &mut String, bundle: &DecisionBundle) {
    push_line(out, "# Aegis Ledger — SOC L2 Incident Triage Report\n");
    push_fmt_line(
        out,
        format_args!("- **Schema Version**: `{}`", bundle.schema_version),
    );
    push_fmt_line(
        out,
        format_args!("- **Requested Mode**: `{}`", bundle.requested_mode),
    );
    push_fmt_line(
        out,
        format_args!("- **Correlation Window**: `{}`", bundle.window_seconds),
    );
    push_fmt_line(
        out,
        format_args!("- **Input Digest (SHA-256)**: `{}`", bundle.input_digest),
    );
    push_fmt_line(
        out,
        format_args!("- **Alerts Ingested**: {}", bundle.alerts.len()),
    );
    push_fmt_line(
        out,
        format_args!("- **Correlated Incidents**: {}", bundle.incidents.len()),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **Ledger Chain**: {} entries | Head `{}`\n",
            bundle.ledger_entry_count, bundle.ledger_head_hash
        ),
    );
}

fn append_executive_summary(out: &mut String, bundle: &DecisionBundle) {
    push_line(out, "## Executive Summary\n");
    push_line(
        out,
        "| Incident ID | Severity | Risk | Verdict | Confidence | Events (Dedup) | Tactics |",
    );
    push_line(out, "|---|---|---:|---|---:|---:|---|");

    for incident in &bundle.incidents {
        let decision = bundle.decisions.get(&incident.id);
        let verdict = decision.map_or("unknown", |d| d.verdict.as_str());
        let confidence = decision.map_or(0, |d| d.confidence);
        let tactics = if incident.tactics.is_empty() {
            "none".to_owned()
        } else {
            incident.tactics.join(", ")
        };
        push_fmt_line(
            out,
            format_args!(
                "| `{}` | `{}` | {}/100 | `{}` | {}% | {} ({}) | {} |",
                incident.id,
                incident.severity,
                incident.risk_score,
                verdict,
                confidence,
                incident.total_events,
                incident.deduplicated_repeats,
                tactics
            ),
        );
    }
    push_line(out, "");
}

fn append_incident_details(out: &mut String, incident: &CorrelatedIncident) {
    push_fmt_line(
        out,
        format_args!("---\n\n## {} — {}\n", incident.id, incident.title),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **Time Span**: `{}` -> `{}`",
            incident.first_seen.to_rfc3339(),
            incident.last_seen.to_rfc3339()
        ),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **Risk & Severity**: `{}/100` (`{}`)",
            incident.risk_score, incident.severity
        ),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **Telemetry Sources**: {}",
            incident
                .sources
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **MITRE ATT&CK Tactics**: {}",
            if incident.tactics.is_empty() {
                "none".to_owned()
            } else {
                incident.tactics.join(" -> ")
            }
        ),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **MITRE ATT&CK Techniques**: {}",
            if incident.techniques.is_empty() {
                "none".to_owned()
            } else {
                incident.techniques.join(", ")
            }
        ),
    );

    push_line(out, "\n### Correlated Entity Pivots\n");
    push_fmt_line(
        out,
        format_args!(
            "- **Source IPs**: {}",
            format_list_or_none(&incident.src_ips)
        ),
    );
    push_fmt_line(
        out,
        format_args!("- **Hosts**: {}", format_list_or_none(&incident.hosts)),
    );
    push_fmt_line(
        out,
        format_args!("- **Users**: {}", format_list_or_none(&incident.users)),
    );
    push_fmt_line(
        out,
        format_args!(
            "- **Process Hashes**: {}",
            format_list_or_none(&incident.process_hashes)
        ),
    );
}

fn append_decision_section(out: &mut String, decision: &TriageDecision) {
    push_line(out, "\n### SOC L2 Triage Verdict\n");
    push_fmt_line(
        out,
        format_args!(
            "- **Verdict**: `{}` (`{}%` confidence)",
            decision.verdict, decision.confidence
        ),
    );
    let model_suffix = decision
        .provenance
        .model
        .as_deref()
        .map_or_else(String::new, |m| format!(", model=`{m}`"));
    push_fmt_line(
        out,
        format_args!(
            "- **Provider Provenance**: requested=`{}`, executed=`{}`, provider=`{}`{model_suffix}",
            decision.provenance.requested_mode,
            decision.provenance.executed_mode,
            decision.provenance.provider_name
        ),
    );
    if let Some(reason) = decision.provenance.fallback_reason.as_deref() {
        push_fmt_line(out, format_args!("- **Fallback Recorded**: `{reason}`"));
    }
    push_fmt_line(out, format_args!("\n{}\n", decision.summary));

    if !decision.evidence_highlights.is_empty() {
        push_line(out, "**Key Evidence:**");
        for item in &decision.evidence_highlights {
            push_fmt_line(out, format_args!("- {item}"));
        }
        push_line(out, "");
    }

    if !decision.recommended_actions.is_empty() {
        push_line(out, "**Recommended Actions:**");
        for action in &decision.recommended_actions {
            push_fmt_line(out, format_args!("- {action}"));
        }
        push_line(out, "");
    }
}

fn append_skills_section(out: &mut String, skills: &[MatchedSkill]) {
    push_line(out, "### Matched SOC L2 Skill Runbooks\n");
    for skill in skills {
        push_fmt_line(
            out,
            format_args!(
                "#### {} (`{}` — match score {})\n",
                skill.skill_name, skill.skill_id, skill.match_score
            ),
        );
        push_fmt_line(
            out,
            format_args!("- **Match Reasons**: {}", skill.match_reasons.join(", ")),
        );
        if let Some(kql) = skill.kql_query.as_deref() {
            push_fmt_line(out, format_args!("- **KQL Pivot**:\n```kql\n{kql}\n```"));
        }
        if let Some(spl) = skill.splunk_query.as_deref() {
            push_fmt_line(
                out,
                format_args!("- **Splunk SPL Pivot**:\n```spl\n{spl}\n```"),
            );
        }
        if let Some(osq) = skill.osquery.as_deref() {
            push_fmt_line(
                out,
                format_args!("- **OSQuery Pivot**:\n```sql\n{osq}\n```"),
            );
        }
        push_line(out, "");
    }
}

fn format_list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "`none`".to_owned()
    } else {
        items
            .iter()
            .map(|item| format!("`{item}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
