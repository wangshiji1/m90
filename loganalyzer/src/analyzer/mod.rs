use crate::models::*;
use std::collections::HashMap;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorAggregation {
    pub error_patterns: Vec<ErrorPattern>,
    pub total_errors: usize,
    pub total_fatal: usize,
    pub error_rate: f64,
    pub errors_by_source: HashMap<String, usize>,
    pub errors_by_hour: HashMap<String, usize>,
    pub top_error_messages: Vec<(String, usize)>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorPattern {
    pub pattern: String,
    pub count: usize,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub sample_message: String,
    pub level: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnomalyReport {
    pub anomalies: Vec<Anomaly>,
    pub risk_score: f64,
    pub summary: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Anomaly {
    pub anomaly_type: AnomalyType,
    pub severity: Severity,
    pub description: String,
    pub affected_entries: usize,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum AnomalyType {
    ErrorSpike,
    SlowResponse,
    RepeatedErrors,
    UnusualStatusCodes,
    HighErrorRate,
    ConnectionFailure,
    SuspiciousPattern,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

pub struct ErrorAggregator;

impl ErrorAggregator {
    pub fn aggregate(entries: &[LogEntry]) -> ErrorAggregation {
        let total = entries.len().max(1);
        let mut error_count = 0;
        let mut fatal_count = 0;
        let mut by_source: HashMap<String, usize> = HashMap::new();
        let mut by_hour: HashMap<String, usize> = HashMap::new();
        let mut message_counts: HashMap<String, (usize, Option<String>, Option<String>, String, String)> = HashMap::new();

        for entry in entries {
            if entry.level.is_error_or_above() {
                error_count += 1;
                if matches!(entry.level, LogLevel::Fatal) {
                    fatal_count += 1;
                }

                *by_source.entry(entry.source.to_string()).or_insert(0) += 1;

                if let Some(ref ts) = entry.timestamp {
                    if ts.len() >= 13 {
                        let hour_key = ts[..13].to_string();
                        *by_hour.entry(hour_key).or_insert(0) += 1;
                    }
                }

                let key = Self::normalize_message(&entry.message);
                let entry_data = message_counts.entry(key).or_insert_with(|| {
                    (0, entry.timestamp.clone(), entry.timestamp.clone(), entry.message.clone(), format!("{:?}", entry.level))
                });
                entry_data.0 += 1;
                entry_data.2 = entry.timestamp.clone().or(entry_data.2.clone());
            }
        }

        let mut patterns: Vec<ErrorPattern> = message_counts
            .into_iter()
            .map(|(pattern, (count, first, last, sample, level))| ErrorPattern {
                pattern,
                count,
                first_seen: first,
                last_seen: last,
                sample_message: sample,
                level,
            })
            .collect();
        patterns.sort_by(|a, b| b.count.cmp(&a.count));

        let top_messages: Vec<(String, usize)> = {
            let mut all_error_messages: HashMap<String, usize> = HashMap::new();
            for entry in entries {
                if entry.level.is_error_or_above() {
                    *all_error_messages.entry(entry.message.clone()).or_insert(0) += 1;
                }
            }
            let mut msg_vec: Vec<(String, usize)> = all_error_messages.into_iter().collect();
            msg_vec.sort_by(|a, b| b.1.cmp(&a.1));
            msg_vec.into_iter().take(10).collect()
        };

        ErrorAggregation {
            error_patterns: patterns,
            total_errors: error_count,
            total_fatal: fatal_count,
            error_rate: error_count as f64 / total as f64 * 100.0,
            errors_by_source: by_source,
            errors_by_hour: by_hour,
            top_error_messages: top_messages,
        }
    }

    fn normalize_message(msg: &str) -> String {
        let re = regex::Regex::new(r"\d+").unwrap();
        re.replace_all(msg, "<N>").to_string()
    }
}

pub struct AnomalyDetector {
    error_rate_threshold: f64,
    spike_factor: f64,
    slow_threshold_ms: f64,
    repeat_threshold: usize,
}

impl AnomalyDetector {
    pub fn new() -> Self {
        Self {
            error_rate_threshold: 10.0,
            spike_factor: 3.0,
            slow_threshold_ms: 5000.0,
            repeat_threshold: 10,
        }
    }

    pub fn with_error_rate_threshold(mut self, threshold: f64) -> Self {
        self.error_rate_threshold = threshold;
        self
    }

    pub fn with_spike_factor(mut self, factor: f64) -> Self {
        self.spike_factor = factor;
        self
    }

    pub fn with_slow_threshold(mut self, ms: f64) -> Self {
        self.slow_threshold_ms = ms;
        self
    }

    pub fn detect(&self, entries: &[LogEntry]) -> AnomalyReport {
        let mut anomalies = Vec::new();

        self.detect_error_spike(entries, &mut anomalies);
        self.detect_high_error_rate(entries, &mut anomalies);
        self.detect_repeated_errors(entries, &mut anomalies);
        self.detect_slow_responses(entries, &mut anomalies);
        self.detect_suspicious_patterns(entries, &mut anomalies);
        self.detect_unusual_status_codes(entries, &mut anomalies);

        let risk_score = self.calculate_risk_score(&anomalies);

        let summary = self.generate_summary(&anomalies, entries.len());

        AnomalyReport {
            anomalies,
            risk_score,
            summary,
        }
    }

    fn detect_error_spike(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let mut hour_counts: HashMap<String, (usize, usize)> = HashMap::new();
        for entry in entries {
            if let Some(ref ts) = entry.timestamp {
                if ts.len() >= 13 {
                    let hour_key = ts[..13].to_string();
                    let data = hour_counts.entry(hour_key).or_insert((0, 0));
                    data.0 += 1;
                    if entry.level.is_error_or_above() {
                        data.1 += 1;
                    }
                }
            }
        }

        if hour_counts.is_empty() {
            return;
        }

        let total_errors: usize = hour_counts.values().map(|(_, e)| e).sum();
        let avg_errors = total_errors as f64 / hour_counts.len() as f64;

        for (hour, (total, errors)) in &hour_counts {
            if *errors as f64 > avg_errors * self.spike_factor && avg_errors > 0.0 {
                let severity = if *errors as f64 > avg_errors * 5.0 {
                    Severity::Critical
                } else if *errors as f64 > avg_errors * 3.0 {
                    Severity::High
                } else {
                    Severity::Medium
                };

                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::ErrorSpike,
                    severity,
                    description: format!(
                        "Error spike detected at {}: {} errors out of {} total (avg: {:.1})",
                        hour, errors, total, avg_errors
                    ),
                    affected_entries: *errors,
                    details: serde_json::json!({
                        "hour": hour,
                        "error_count": errors,
                        "total_count": total,
                        "average": avg_errors,
                        "spike_factor": *errors as f64 / avg_errors,
                    }),
                });
            }
        }
    }

    fn detect_high_error_rate(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let total = entries.len().max(1);
        let error_count = entries.iter().filter(|e| e.level.is_error_or_above()).count();
        let rate = error_count as f64 / total as f64 * 100.0;

        if rate > self.error_rate_threshold {
            let severity = if rate > 50.0 {
                Severity::Critical
            } else if rate > 25.0 {
                Severity::High
            } else {
                Severity::Medium
            };

            anomalies.push(Anomaly {
                anomaly_type: AnomalyType::HighErrorRate,
                severity,
                description: format!(
                    "High error rate: {:.1}% ({} errors out of {} entries)",
                    rate, error_count, total
                ),
                affected_entries: error_count,
                details: serde_json::json!({
                    "error_rate": rate,
                    "error_count": error_count,
                    "total_count": total,
                }),
            });
        }
    }

    fn detect_repeated_errors(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let mut msg_counts: HashMap<String, usize> = HashMap::new();
        for entry in entries {
            if entry.level.is_error_or_above() {
                let normalized = ErrorAggregator::normalize_message(&entry.message);
                *msg_counts.entry(normalized).or_insert(0) += 1;
            }
        }

        for (msg, count) in msg_counts {
            if count >= self.repeat_threshold {
                let severity = if count >= 100 {
                    Severity::Critical
                } else if count >= 50 {
                    Severity::High
                } else {
                    Severity::Medium
                };

                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::RepeatedErrors,
                    severity,
                    description: format!(
                        "Repeated error pattern ({} occurrences): {}",
                        count,
                        if msg.len() > 80 { &msg[..80] } else { &msg }
                    ),
                    affected_entries: count,
                    details: serde_json::json!({
                        "pattern": msg,
                        "count": count,
                    }),
                });
            }
        }
    }

    fn detect_slow_responses(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let mut slow_count = 0;
        let mut slow_entries = Vec::new();

        for entry in entries {
            if let Some(rt) = entry.fields.get("request_time") {
                if let Some(time) = rt.as_f64() {
                    if time * 1000.0 > self.slow_threshold_ms {
                        slow_count += 1;
                        if slow_entries.len() < 5 {
                            slow_entries.push(serde_json::json!({
                                "uri": entry.fields.get("uri").and_then(|v| v.as_str()).unwrap_or("unknown"),
                                "request_time_ms": time * 1000.0,
                            }));
                        }
                    }
                }
            }

            if let Some(dur) = entry.fields.get("duration_ms") {
                if let Some(time) = dur.as_f64() {
                    if time > self.slow_threshold_ms {
                        slow_count += 1;
                    }
                }
            }
        }

        if slow_count > 0 {
            let severity = if slow_count >= 50 {
                Severity::High
            } else if slow_count >= 10 {
                Severity::Medium
            } else {
                Severity::Low
            };

            anomalies.push(Anomaly {
                anomaly_type: AnomalyType::SlowResponse,
                severity,
                description: format!(
                    "Slow responses detected: {} requests exceeding {}ms threshold",
                    slow_count, self.slow_threshold_ms as u64
                ),
                affected_entries: slow_count,
                details: serde_json::json!({
                    "slow_count": slow_count,
                    "threshold_ms": self.slow_threshold_ms,
                    "samples": slow_entries,
                }),
            });
        }
    }

    fn detect_suspicious_patterns(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let mut ip_error_counts: HashMap<String, usize> = HashMap::new();
        let mut path_scanning: HashMap<String, Vec<String>> = HashMap::new();

        for entry in entries {
            if matches!(entry.source, LogSource::NginxAccess) {
                if entry.level.is_error_or_above() {
                    if let Some(ip) = entry.fields.get("remote_addr").and_then(|v| v.as_str()) {
                        *ip_error_counts.entry(ip.to_string()).or_insert(0) += 1;
                    }
                }

                if let (Some(ip), Some(uri)) = (
                    entry.fields.get("remote_addr").and_then(|v| v.as_str()),
                    entry.fields.get("uri").and_then(|v| v.as_str()),
                ) {
                    let paths = path_scanning.entry(ip.to_string()).or_insert_with(Vec::new);
                    if paths.len() < 200 && !paths.contains(&uri.to_string()) {
                        paths.push(uri.to_string());
                    }
                }
            }
        }

        for (ip, count) in &ip_error_counts {
            if *count >= 20 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::SuspiciousPattern,
                    severity: if *count >= 100 { Severity::High } else { Severity::Medium },
                    description: format!("IP {} generated {} error responses", ip, count),
                    affected_entries: *count,
                    details: serde_json::json!({ "ip": ip, "error_count": count }),
                });
            }
        }

        for (ip, paths) in &path_scanning {
            if paths.len() >= 20 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::SuspiciousPattern,
                    severity: Severity::High,
                    description: format!("IP {} scanning {} different paths (possible enumeration)", ip, paths.len()),
                    affected_entries: paths.len(),
                    details: serde_json::json!({
                        "ip": ip,
                        "path_count": paths.len(),
                        "sample_paths": paths.iter().take(5).collect::<Vec<_>>(),
                    }),
                });
            }
        }
    }

    fn detect_unusual_status_codes(&self, entries: &[LogEntry], anomalies: &mut Vec<Anomaly>) {
        let mut status_counts: HashMap<u16, usize> = HashMap::new();
        for entry in entries {
            if matches!(entry.source, LogSource::NginxAccess) {
                if let Some(status) = entry.fields.get("status").and_then(|v| v.as_u64()) {
                    *status_counts.entry(status as u16).or_insert(0) += 1;
                }
            }
        }

        let total: usize = status_counts.values().sum();
        if total == 0 {
            return;
        }

        let mut unusual = Vec::new();
        for (code, count) in &status_counts {
            if (*code >= 500 && *count as f64 / total as f64 > 0.1)
                || (*code == 403 && *count as f64 / total as f64 > 0.2)
            {
                unusual.push((*code, *count));
            }
        }

        if !unusual.is_empty() {
            let total_unusual: usize = unusual.iter().map(|(_, c)| c).sum();
            anomalies.push(Anomaly {
                anomaly_type: AnomalyType::UnusualStatusCodes,
                severity: if total_unusual as f64 / total as f64 > 0.3 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                description: format!(
                    "Unusual HTTP status code distribution: {}",
                    unusual
                        .iter()
                        .map(|(c, n)| format!("{} ({} occurrences)", c, n))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                affected_entries: total_unusual,
                details: serde_json::json!({
                    "unusual_codes": unusual.iter().map(|(c, n)| serde_json::json!({"code": c, "count": n})).collect::<Vec<_>>(),
                }),
            });
        }
    }

    fn calculate_risk_score(&self, anomalies: &[Anomaly]) -> f64 {
        let mut score: f64 = 0.0;
        for anomaly in anomalies {
            score += match anomaly.severity {
                Severity::Critical => 25.0,
                Severity::High => 15.0,
                Severity::Medium => 8.0,
                Severity::Low => 3.0,
            };
        }
        (score).min(100.0)
    }

    fn generate_summary(&self, anomalies: &[Anomaly], total_entries: usize) -> String {
        let critical = anomalies.iter().filter(|a| matches!(a.severity, Severity::Critical)).count();
        let high = anomalies.iter().filter(|a| matches!(a.severity, Severity::High)).count();
        let medium = anomalies.iter().filter(|a| matches!(a.severity, Severity::Medium)).count();
        let low = anomalies.iter().filter(|a| matches!(a.severity, Severity::Low)).count();

        format!(
            "Analysis of {} log entries found {} anomalies: {} critical, {} high, {} medium, {} low",
            total_entries,
            anomalies.len(),
            critical,
            high,
            medium,
            low
        )
    }
}
