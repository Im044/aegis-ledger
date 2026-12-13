//! Deterministic sliding-window alert correlation, deduplication, and MITRE ATT&CK mapping.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use crate::error::AegisError;
use crate::types::{
    AlertId, AlertSource, CorrelatedIncident, IncidentId, NormalizedAlert, Severity, Sha256Digest,
    WindowSeconds,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    source: AlertSource,
    title: String,
    src_ip: Option<String>,
    host: Option<String>,
    user: Option<String>,
    process_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct IncidentCluster {
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    alerts: Vec<NormalizedAlert>,
    dedup_seen: BTreeMap<DedupKey, DateTime<Utc>>,
    total_events: usize,
    deduplicated_repeats: usize,
    src_ips: BTreeSet<String>,
    hosts: BTreeSet<String>,
    users: BTreeSet<String>,
    process_hashes: BTreeSet<String>,
}

impl IncidentCluster {
    fn from_alert(alert: NormalizedAlert) -> Self {
        let mut src_ips = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut users = BTreeSet::new();
        let mut process_hashes = BTreeSet::new();
        insert_pivots(
            &alert,
            &mut src_ips,
            &mut hosts,
            &mut users,
            &mut process_hashes,
        );

        let mut dedup_seen = BTreeMap::new();
        dedup_seen.insert(dedup_key(&alert), alert.timestamp);

        Self {
            first_seen: alert.timestamp,
            last_seen: alert.timestamp,
            alerts: vec![alert],
            dedup_seen,
            total_events: 1,
            deduplicated_repeats: 0,
            src_ips,
            hosts,
            users,
            process_hashes,
        }
    }

    fn shares_pivot_with(&self, alert: &NormalizedAlert) -> bool {
        if let Some(ip) = normalize_pivot(alert.pivots.src_ip.as_deref())
            && self.src_ips.contains(&ip)
        {
            return true;
        }
        if let Some(host) = normalize_pivot(alert.pivots.host.as_deref())
            && self.hosts.contains(&host)
        {
            return true;
        }
        if let Some(user) = normalize_pivot(alert.pivots.user.as_deref())
            && self.users.contains(&user)
        {
            return true;
        }
        if let Some(hash) = normalize_pivot(alert.pivots.process_hash.as_deref())
            && self.process_hashes.contains(&hash)
        {
            return true;
        }
        false
    }

    fn within_window(&self, ts: DateTime<Utc>, window_secs: i64) -> bool {
        let delta = ts.signed_duration_since(self.last_seen).num_seconds();
        delta >= 0 && delta <= window_secs
    }

    fn absorb_alert(&mut self, alert: NormalizedAlert, window_secs: i64) {
        if alert.timestamp < self.first_seen {
            self.first_seen = alert.timestamp;
        }
        if alert.timestamp > self.last_seen {
            self.last_seen = alert.timestamp;
        }

        insert_pivots(
            &alert,
            &mut self.src_ips,
            &mut self.hosts,
            &mut self.users,
            &mut self.process_hashes,
        );

        self.total_events = self.total_events.saturating_add(1);
        let key = dedup_key(&alert);
        if let Some(prev_ts) = self.dedup_seen.get(&key) {
            let delta = alert
                .timestamp
                .signed_duration_since(*prev_ts)
                .num_seconds();
            if delta >= 0 && delta <= window_secs {
                self.deduplicated_repeats = self.deduplicated_repeats.saturating_add(1);
                self.dedup_seen.insert(key, alert.timestamp);
                return;
            }
        }

        self.dedup_seen.insert(key, alert.timestamp);
        self.alerts.push(alert);
    }

    fn merge_from(&mut self, other: Self, window_secs: i64) {
        if other.first_seen < self.first_seen {
            self.first_seen = other.first_seen;
        }
        if other.last_seen > self.last_seen {
            self.last_seen = other.last_seen;
        }
        self.src_ips.extend(other.src_ips);
        self.hosts.extend(other.hosts);
        self.users.extend(other.users);
        self.process_hashes.extend(other.process_hashes);
        for alert in other.alerts {
            self.absorb_alert(alert, window_secs);
        }
        self.deduplicated_repeats = self
            .deduplicated_repeats
            .saturating_add(other.deduplicated_repeats);
        self.total_events = self.alerts.len().saturating_add(self.deduplicated_repeats);
    }
}

/// Correlate normalized alerts into deterministic SOC incidents using sliding-window
/// entity-pivot correlation and repeat deduplication.
///
/// # Errors
/// Returns [`AegisError::Validation`] if `alerts` is empty or window arithmetic overflows.
pub fn correlate_alerts(
    alerts: &[NormalizedAlert],
    window: WindowSeconds,
) -> Result<Vec<CorrelatedIncident>, AegisError> {
    if alerts.is_empty() {
        return Err(AegisError::validation(
            "alerts",
            "cannot correlate an empty alert set",
        ));
    }

    let window_secs = i64::try_from(window.as_u64()).map_err(|_| {
        AegisError::validation("window_seconds", "window exceeds signed 64-bit range")
    })?;

    let mut sorted = alerts.to_vec();
    sorted.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));

    let mut clusters: Vec<IncidentCluster> = Vec::new();
    for alert in sorted {
        let mut matching_indices = Vec::new();
        for (idx, cluster) in clusters.iter().enumerate() {
            if cluster.within_window(alert.timestamp, window_secs)
                && cluster.shares_pivot_with(&alert)
            {
                matching_indices.push(idx);
            }
        }

        if let Some(&primary_idx) = matching_indices.first() {
            let mut merged_others = Vec::new();
            for &idx in matching_indices.iter().skip(1).rev() {
                merged_others.push(clusters.remove(idx));
            }
            if let Some(primary) = clusters.get_mut(primary_idx) {
                for other in merged_others.into_iter().rev() {
                    primary.merge_from(other, window_secs);
                }
                primary.absorb_alert(alert, window_secs);
            }
        } else {
            clusters.push(IncidentCluster::from_alert(alert));
        }
    }

    let mut incidents = Vec::with_capacity(clusters.len());
    for cluster in clusters {
        incidents.push(finalize_incident(cluster)?);
    }

    incidents.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.first_seen.cmp(&b.first_seen))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(incidents)
}

fn finalize_incident(mut cluster: IncidentCluster) -> Result<CorrelatedIncident, AegisError> {
    cluster
        .alerts
        .sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));

    let mut sources_set = BTreeSet::new();
    let mut tactics_set = BTreeSet::new();
    let mut techniques_set = BTreeSet::new();
    let mut tags_set = BTreeSet::new();
    let mut alert_ids: Vec<AlertId> = Vec::with_capacity(cluster.alerts.len());
    let mut max_sev = Severity::Low;

    for alert in &cluster.alerts {
        sources_set.insert(alert.source);
        if alert.severity > max_sev {
            max_sev = alert.severity;
        }
        alert_ids.push(alert.id.clone());
        for tag in &alert.tags {
            tags_set.insert(tag.clone());
        }
        let (mapped_tactics, mapped_techniques) = infer_mitre_mapping(alert);
        tactics_set.extend(mapped_tactics);
        techniques_set.extend(mapped_techniques);
    }

    let mut tactics: Vec<String> = tactics_set.into_iter().collect();
    tactics.sort_by_key(|t| kill_chain_rank(t));
    let techniques: Vec<String> = techniques_set.into_iter().collect();
    let sources: Vec<AlertSource> = sources_set.into_iter().collect();
    let tags: Vec<String> = tags_set.into_iter().collect();

    let risk_score = compute_risk_score(
        max_sev,
        sources.len(),
        tactics.len(),
        cluster.alerts.len(),
        cluster.deduplicated_repeats,
    );
    let severity = Severity::from_score(risk_score).max(max_sev);

    let seed = serde_json::json!({
        "first_seen": cluster.first_seen.to_rfc3339(),
        "alert_ids": alert_ids,
    });
    let seed_digest = Sha256Digest::from_json(&seed)?;
    let short_hex: String = seed_digest.as_str().chars().take(12).collect();
    let id = IncidentId::try_from(format!("INC-{short_hex}"))?;

    let title = build_incident_title(&cluster.alerts, &tactics, &cluster.hosts, &cluster.users);

    Ok(CorrelatedIncident {
        id,
        title,
        first_seen: cluster.first_seen,
        last_seen: cluster.last_seen,
        risk_score,
        severity,
        total_events: cluster.total_events,
        deduplicated_repeats: cluster.deduplicated_repeats,
        sources,
        tactics,
        techniques,
        src_ips: cluster.src_ips.into_iter().collect(),
        hosts: cluster.hosts.into_iter().collect(),
        users: cluster.users.into_iter().collect(),
        process_hashes: cluster.process_hashes.into_iter().collect(),
        alert_ids,
        alerts: cluster.alerts,
        tags,
    })
}

fn compute_risk_score(
    max_sev: Severity,
    source_count: usize,
    tactic_count: usize,
    unique_alerts: usize,
    dedup_repeats: usize,
) -> u8 {
    let base: usize = match max_sev {
        Severity::Low => 20,
        Severity::Medium => 40,
        Severity::High => 65,
        Severity::Critical => 80,
    };
    let source_bonus = source_count.saturating_sub(1).saturating_mul(10).min(20);
    let tactic_bonus = tactic_count.saturating_sub(1).saturating_mul(8).min(20);
    let breadth_bonus = unique_alerts.saturating_sub(1).saturating_mul(3).min(12);
    let repeat_bonus = dedup_repeats.min(20) / 5 * 2;

    let total = base
        .saturating_add(source_bonus)
        .saturating_add(tactic_bonus)
        .saturating_add(breadth_bonus)
        .saturating_add(repeat_bonus)
        .min(100);

    u8::try_from(total).unwrap_or(100)
}

fn infer_mitre_mapping(alert: &NormalizedAlert) -> (Vec<String>, Vec<String>) {
    let mut tactics = BTreeSet::new();
    let mut techniques = BTreeSet::new();

    if let Some(tactic) = alert.mitre_tactic.as_deref() {
        let clean = tactic.trim();
        if !clean.is_empty() {
            tactics.insert(clean.to_owned());
        }
    }
    if let Some(tech) = alert.mitre_technique.as_deref() {
        let clean = tech.trim();
        if !clean.is_empty() {
            techniques.insert(clean.to_ascii_uppercase());
        }
    }

    let text = format!(
        "{} {} {} {}",
        alert.title.to_ascii_lowercase(),
        alert
            .event_code
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase(),
        alert
            .pivots
            .command_line
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase(),
        alert.tags.join(" ")
    );

    if text.contains("4625")
        || text.contains("brute")
        || text.contains("password spray")
        || text.contains("failed logon")
        || text.contains("signin") && alert.outcome.as_deref() == Some("failure")
    {
        tactics.insert("TA0006 Credential Access".to_owned());
        techniques.insert("T1110".to_owned());
    }

    if text.contains("attachuserpolicy")
        || text.contains("putrolepolicy")
        || text.contains("addmember")
        || text.contains("privilege")
        || text.contains("escalation")
        || text.contains("4672")
        || text.contains("admin") && text.contains("iam")
    {
        tactics.insert("TA0004 Privilege Escalation".to_owned());
        techniques.insert("T1098".to_owned());
    }

    if text.contains("powershell")
        || text.contains("encodedcommand")
        || text.contains("-enc")
        || text.contains("cmd.exe")
        || text.contains("execution")
        || alert.event_code.as_deref() == Some("4688")
        || (alert.source == AlertSource::Sysmon && alert.event_code.as_deref() == Some("1"))
    {
        tactics.insert("TA0002 Execution".to_owned());
        techniques.insert("T1059".to_owned());
    }

    if text.contains("beacon")
        || text.contains("c2")
        || text.contains("command and control")
        || text.contains("dns tunnel")
        || (alert.source == AlertSource::Sysmon && alert.event_code.as_deref() == Some("3"))
    {
        tactics.insert("TA0011 Command and Control".to_owned());
        techniques.insert("T1071".to_owned());
    }

    if text.contains("exfil") || text.contains("bytes_out") || text.contains("large outbound") {
        tactics.insert("TA0010 Exfiltration".to_owned());
        techniques.insert("T1041".to_owned());
    }

    if text.contains("lateral") || text.contains("psexec") || text.contains("wmiexec") {
        tactics.insert("TA0008 Lateral Movement".to_owned());
        techniques.insert("T1021".to_owned());
    }

    if tactics.is_empty() {
        tactics.insert("TA0001 Initial Access".to_owned());
    }

    (
        tactics.into_iter().collect(),
        techniques.into_iter().collect(),
    )
}

fn kill_chain_rank(tactic: &str) -> u8 {
    if tactic.starts_with("TA0001") {
        1
    } else if tactic.starts_with("TA0002") {
        2
    } else if tactic.starts_with("TA0003") {
        3
    } else if tactic.starts_with("TA0004") {
        4
    } else if tactic.starts_with("TA0005") {
        5
    } else if tactic.starts_with("TA0006") {
        6
    } else if tactic.starts_with("TA0007") {
        7
    } else if tactic.starts_with("TA0008") {
        8
    } else if tactic.starts_with("TA0009") {
        9
    } else if tactic.starts_with("TA0011") {
        10
    } else if tactic.starts_with("TA0010") {
        11
    } else {
        99
    }
}

fn build_incident_title(
    alerts: &[NormalizedAlert],
    tactics: &[String],
    hosts: &BTreeSet<String>,
    users: &BTreeSet<String>,
) -> String {
    let lead_title = alerts
        .iter()
        .max_by_key(|a| a.severity)
        .map_or("Correlated Security Incident", |a| a.title.as_str());

    let scope = hosts
        .iter()
        .next()
        .or_else(|| users.iter().next())
        .map(String::as_str);

    match (scope, tactics.len()) {
        (Some(target), n) if n > 1 => format!("{lead_title} ({n}-stage kill chain on {target})"),
        (Some(target), _) => format!("{lead_title} on {target}"),
        (None, n) if n > 1 => format!("{lead_title} ({n}-stage kill chain)"),
        (None, _) => lead_title.to_owned(),
    }
}

fn insert_pivots(
    alert: &NormalizedAlert,
    src_ips: &mut BTreeSet<String>,
    hosts: &mut BTreeSet<String>,
    users: &mut BTreeSet<String>,
    process_hashes: &mut BTreeSet<String>,
) {
    if let Some(ip) = normalize_pivot(alert.pivots.src_ip.as_deref()) {
        src_ips.insert(ip);
    }
    if let Some(host) = normalize_pivot(alert.pivots.host.as_deref()) {
        hosts.insert(host);
    }
    if let Some(user) = normalize_pivot(alert.pivots.user.as_deref()) {
        users.insert(user);
    }
    if let Some(hash) = normalize_pivot(alert.pivots.process_hash.as_deref()) {
        process_hashes.insert(hash);
    }
}

fn normalize_pivot(val: Option<&str>) -> Option<String> {
    let trimmed = val?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn dedup_key(alert: &NormalizedAlert) -> DedupKey {
    DedupKey {
        source: alert.source,
        title: alert.title.to_ascii_lowercase(),
        src_ip: normalize_pivot(alert.pivots.src_ip.as_deref()),
        host: normalize_pivot(alert.pivots.host.as_deref()),
        user: normalize_pivot(alert.pivots.user.as_deref()),
        process_hash: normalize_pivot(alert.pivots.process_hash.as_deref()),
    }
}
