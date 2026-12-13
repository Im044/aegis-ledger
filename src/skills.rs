//! Portable Markdown + YAML frontmatter SOC L2 skill runbook loader and matcher.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;

use crate::error::AegisError;
use crate::types::{CorrelatedIncident, MatchedSkill, Severity, SkillRunbook};

/// Load and parse all `*.md` skill runbooks from `skills_dir` in deterministic filename order.
///
/// # Errors
/// Returns [`AegisError::Io`] if the directory cannot be read, or [`AegisError::Parse`] /
/// [`AegisError::Validation`] if any runbook has malformed frontmatter.
pub fn load_skills_dir(skills_dir: &Path) -> Result<Vec<SkillRunbook>, AegisError> {
    let entries = fs::read_dir(skills_dir).map_err(|err| AegisError::io(skills_dir, err))?;

    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| AegisError::io(skills_dir, err))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("md") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut runbooks = Vec::with_capacity(paths.len());
    for path in paths {
        let content = fs::read_to_string(&path).map_err(|err| AegisError::io(&path, err))?;
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("unknown.md")
            .to_owned();
        runbooks.push(parse_skill_markdown(&content, &filename)?);
    }

    Ok(runbooks)
}

/// Parse a single Markdown skill runbook with YAML-like frontmatter.
///
/// # Errors
/// Returns [`AegisError::Parse`] or [`AegisError::Validation`] if frontmatter delimiters
/// or required fields (`id`, `name`) are missing or malformed.
pub fn parse_skill_markdown(content: &str, source_file: &str) -> Result<SkillRunbook, AegisError> {
    let normalized = content.replace("\r\n", "\n");
    let mut lines = normalized.lines();

    let Some(first_line) = lines.next() else {
        return Err(AegisError::parse(source_file, "empty skill runbook file"));
    };
    if first_line.trim() != "---" {
        return Err(AegisError::parse(
            source_file,
            "skill runbook must start with `---` frontmatter delimiter",
        ));
    }

    let mut frontmatter_lines = Vec::new();
    let mut found_closing = false;
    for line in &mut lines {
        if line.trim() == "---" {
            found_closing = true;
            break;
        }
        frontmatter_lines.push(line);
    }

    if !found_closing {
        return Err(AegisError::parse(
            source_file,
            "missing closing `---` frontmatter delimiter",
        ));
    }

    let body_lines: Vec<&str> = lines.collect();
    let fields = parse_frontmatter_map(&frontmatter_lines, source_file)?;

    let id = fields
        .scalars
        .get("id")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AegisError::validation("skill.id", format!("missing `id` in {source_file}"))
        })?;
    let name = fields
        .scalars
        .get("name")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AegisError::validation("skill.name", format!("missing `name` in {source_file}"))
        })?;

    let tactics = fields.lists.get("tactics").cloned().unwrap_or_default();
    let techniques = fields
        .lists
        .get("techniques")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.to_ascii_uppercase())
        .collect();
    let tags = fields
        .lists
        .get("tags")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();

    let severity_floor = match fields.scalars.get("severity_floor") {
        Some(raw) => Severity::from_str(raw)?,
        None => Severity::Low,
    };

    let kql_query = fields
        .scalars
        .get("kql_query")
        .cloned()
        .filter(|s| !s.is_empty());
    let splunk_query = fields
        .scalars
        .get("splunk_query")
        .cloned()
        .filter(|s| !s.is_empty());
    let osquery = fields
        .scalars
        .get("osquery")
        .cloned()
        .filter(|s| !s.is_empty());
    let containment_actions = fields
        .lists
        .get("containment_actions")
        .cloned()
        .unwrap_or_default();

    let summary = extract_summary(&body_lines);

    Ok(SkillRunbook {
        id,
        name,
        tactics,
        techniques,
        tags,
        severity_floor,
        kql_query,
        splunk_query,
        osquery,
        containment_actions,
        summary,
        source_file: source_file.to_owned(),
    })
}

/// Match loaded skill runbooks deterministically against a correlated incident.
pub fn match_skills(incident: &CorrelatedIncident, runbooks: &[SkillRunbook]) -> Vec<MatchedSkill> {
    let inc_tactics_upper: BTreeSet<String> = incident
        .tactics
        .iter()
        .flat_map(|t| {
            let upper = t.to_ascii_uppercase();
            let code = upper.split_whitespace().next().unwrap_or("").to_owned();
            [upper, code]
        })
        .filter(|s| !s.is_empty())
        .collect();

    let inc_tech_upper: BTreeSet<String> = incident
        .techniques
        .iter()
        .map(|t| t.to_ascii_uppercase())
        .collect();

    let mut inc_tags_lower: BTreeSet<String> = incident
        .tags
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    for word in incident
        .title
        .split(|c: char| !c.is_alphanumeric() && c != '_')
    {
        let lower = word.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            inc_tags_lower.insert(lower);
        }
    }

    let mut matched = Vec::new();
    for rb in runbooks {
        let mut score = 0_u32;
        let mut reasons = Vec::new();

        for tech in &rb.techniques {
            if inc_tech_upper.contains(tech) {
                score = score.saturating_add(40);
                reasons.push(format!("technique:{tech}"));
            }
        }

        for tactic in &rb.tactics {
            let upper = tactic.to_ascii_uppercase();
            let prefix = upper.split_whitespace().next().unwrap_or("");
            if inc_tactics_upper.contains(&upper)
                || (!prefix.is_empty() && inc_tactics_upper.contains(prefix))
            {
                score = score.saturating_add(25);
                reasons.push(format!("tactic:{tactic}"));
            }
        }

        for tag in &rb.tags {
            if inc_tags_lower.contains(tag) {
                score = score.saturating_add(10);
                reasons.push(format!("tag:{tag}"));
            }
        }

        if score == 0 {
            continue;
        }

        if incident.severity >= rb.severity_floor {
            score = score.saturating_add(5);
        }

        matched.push(MatchedSkill {
            skill_id: rb.id.clone(),
            skill_name: rb.name.clone(),
            match_score: score,
            match_reasons: reasons,
            kql_query: rb
                .kql_query
                .as_deref()
                .map(|q| interpolate_query(q, incident)),
            splunk_query: rb
                .splunk_query
                .as_deref()
                .map(|q| interpolate_query(q, incident)),
            osquery: rb
                .osquery
                .as_deref()
                .map(|q| interpolate_query(q, incident)),
            containment_actions: rb.containment_actions.clone(),
        });
    }

    matched.sort_by(|a, b| {
        b.match_score
            .cmp(&a.match_score)
            .then_with(|| a.skill_id.cmp(&b.skill_id))
    });
    matched
}

#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "runbook query templates intentionally use {field} placeholder tokens"
)]
fn interpolate_query(template: &str, incident: &CorrelatedIncident) -> String {
    let src_ip = incident.src_ips.first().map_or("<src_ip>", String::as_str);
    let host = incident.hosts.first().map_or("<host>", String::as_str);
    let user = incident.users.first().map_or("<user>", String::as_str);
    let process_hash = incident
        .process_hashes
        .first()
        .map_or("<process_hash>", String::as_str);

    template
        .replace("{src_ip}", src_ip)
        .replace("{host}", host)
        .replace("{user}", user)
        .replace("{process_hash}", process_hash)
}

struct FrontmatterMap {
    scalars: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
}

fn parse_frontmatter_map(lines: &[&str], source_file: &str) -> Result<FrontmatterMap, AegisError> {
    let mut scalars = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_list_key: Option<String> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(item) = trimmed.strip_prefix("- ") {
            let Some(ref key) = current_list_key else {
                return Err(AegisError::parse(
                    format!("{source_file}:frontmatter line {}", idx.saturating_add(2)),
                    "list item found without preceding key",
                ));
            };
            let cleaned = strip_quotes(item.trim());
            if !cleaned.is_empty() {
                lists.entry(key.clone()).or_default().push(cleaned);
            }
            continue;
        }

        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            return Err(AegisError::parse(
                format!("{source_file}:frontmatter line {}", idx.saturating_add(2)),
                format!("expected `key: value`, found `{trimmed}`"),
            ));
        };

        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        current_list_key = None;

        if val.is_empty() {
            lists.entry(key.clone()).or_default();
            current_list_key = Some(key);
        } else if val.starts_with('[') && val.ends_with(']') {
            let inner = val
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or("");
            let items: Vec<String> = inner
                .split(',')
                .map(|part| strip_quotes(part.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            lists.insert(key, items);
        } else {
            scalars.insert(key, strip_quotes(val));
        }
    }

    Ok(FrontmatterMap { scalars, lists })
}

fn strip_quotes(s: &str) -> String {
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return inner.to_owned();
    }
    s.to_owned()
}

fn extract_summary(body_lines: &[&str]) -> String {
    let mut paragraphs = Vec::new();
    let mut current = Vec::new();

    for line in body_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !current.is_empty() {
                paragraphs.push(current.join(" "));
                current.clear();
            }
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("```") {
            if !current.is_empty() {
                paragraphs.push(current.join(" "));
                current.clear();
            }
            continue;
        }
        current.push(trimmed.to_owned());
    }
    if !current.is_empty() {
        paragraphs.push(current.join(" "));
    }

    paragraphs
        .into_iter()
        .next()
        .unwrap_or_else(|| "SOC L2 investigation and containment runbook.".to_owned())
}
