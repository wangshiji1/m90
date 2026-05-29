use crate::analyzer::Severity;
use crate::models::{LogEntry, LogSource};
use colored::Colorize;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub name: String,
    pub enabled: bool,
    #[serde(rename = "type")]
    pub rule_type: AlertRuleType,
    pub conditions: Vec<AlertCondition>,
    pub cooldown_secs: u64,
    pub severity: Severity,
    pub message_template: String,
    pub notifications: Vec<NotificationChannel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertRuleType {
    ErrorMatch,
    ErrorRateExceeds,
    ErrorCountExceeds,
    KeywordMatch,
    PatternMatch,
    AnomalyTrigger,
    StatusCodeMatch,
    ResponseTimeExceeds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertCondition {
    pub field: String,
    pub operator: ConditionOperator,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOperator {
    Equals,
    NotEquals,
    Contains,
    Matches,
    GreaterThan,
    LessThan,
    GreaterThanOrEqual,
    LessThanOrEqual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannel {
    Console,
    File { path: String },
    Webhook { url: String, headers: HashMap<String, String> },
    Command { cmd: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub rule_name: String,
    pub severity: Severity,
    pub message: String,
    pub timestamp: String,
    pub matched_entry: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    pub rules: Vec<AlertRule>,
}

impl AlertConfig {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn with_default_rules() -> Self {
        let mut rules = Vec::new();

        rules.push(AlertRule {
            name: "fatal-error-alert".to_string(),
            enabled: true,
            rule_type: AlertRuleType::ErrorMatch,
            conditions: vec![AlertCondition {
                field: "level".to_string(),
                operator: ConditionOperator::Equals,
                value: "Fatal".to_string(),
            }],
            cooldown_secs: 60,
            severity: Severity::Critical,
            message_template: "FATAL error detected: {{message}}".to_string(),
            notifications: vec![NotificationChannel::Console],
        });

        rules.push(AlertRule {
            name: "high-error-rate".to_string(),
            enabled: true,
            rule_type: AlertRuleType::ErrorRateExceeds,
            conditions: vec![AlertCondition {
                field: "error_rate".to_string(),
                operator: ConditionOperator::GreaterThan,
                value: "50".to_string(),
            }],
            cooldown_secs: 300,
            severity: Severity::Critical,
            message_template: "Error rate exceeded 50%: {{error_rate}}%".to_string(),
            notifications: vec![NotificationChannel::Console],
        });

        rules.push(AlertRule {
            name: "5xx-status-alert".to_string(),
            enabled: true,
            rule_type: AlertRuleType::StatusCodeMatch,
            conditions: vec![AlertCondition {
                field: "status".to_string(),
                operator: ConditionOperator::Matches,
                value: "5\\d{2}".to_string(),
            }],
            cooldown_secs: 30,
            severity: Severity::High,
            message_template: "5xx server error: status={{status}}, uri={{uri}}".to_string(),
            notifications: vec![NotificationChannel::Console],
        });

        rules.push(AlertRule {
            name: "slow-response-alert".to_string(),
            enabled: true,
            rule_type: AlertRuleType::ResponseTimeExceeds,
            conditions: vec![AlertCondition {
                field: "request_time".to_string(),
                operator: ConditionOperator::GreaterThan,
                value: "5.0".to_string(),
            }],
            cooldown_secs: 120,
            severity: Severity::Medium,
            message_template: "Slow response: {{request_time}}s on {{uri}}".to_string(),
            notifications: vec![NotificationChannel::Console],
        });

        Self { rules }
    }

    pub fn load_from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: AlertConfig = serde_json::from_str(&content)?;
        Ok(config)
    }

    pub fn save_to_file(&self, path: &str) -> anyhow::Result<()> {
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    pub fn export_template(path: &str) -> anyhow::Result<()> {
        let template = Self::with_default_rules();
        template.save_to_file(path)
    }
}

pub struct AlertEngine {
    config: AlertConfig,
    last_triggered: HashMap<String, std::time::Instant>,
    events: Vec<AlertEvent>,
    compiled_regexes: HashMap<String, Regex>,
}

impl AlertEngine {
    pub fn new(config: AlertConfig) -> Self {
        let mut compiled_regexes = HashMap::new();
        for rule in &config.rules {
            for condition in &rule.conditions {
                if matches!(condition.operator, ConditionOperator::Matches) {
                    if let Ok(re) = Regex::new(&condition.value) {
                        compiled_regexes.insert(format!("{}-{}", rule.name, condition.field), re);
                    }
                }
            }
        }

        Self {
            config,
            last_triggered: HashMap::new(),
            events: Vec::new(),
            compiled_regexes,
        }
    }

    pub fn check_entry(&mut self, entry: &LogEntry) -> Vec<AlertEvent> {
        let mut triggered = Vec::new();

        for rule in &self.config.rules {
            if !rule.enabled {
                continue;
            }

            if self.is_in_cooldown(&rule.name, rule.cooldown_secs) {
                continue;
            }

            if self.matches_rule(rule, entry) {
                let event = self.create_event(rule, entry);
                self.last_triggered.insert(rule.name.clone(), std::time::Instant::now());
                self.dispatch_notifications(rule, &event);
                triggered.push(event.clone());
                self.events.push(event);
            }
        }

        triggered
    }

    pub fn check_aggregate(
        &mut self,
        error_rate: f64,
        error_count: usize,
        total_count: usize,
    ) -> Vec<AlertEvent> {
        let mut triggered = Vec::new();

        for rule in &self.config.rules {
            if !rule.enabled {
                continue;
            }
            if self.is_in_cooldown(&rule.name, rule.cooldown_secs) {
                continue;
            }

            let matched = match rule.rule_type {
                AlertRuleType::ErrorRateExceeds => {
                    rule.conditions.iter().any(|c| {
                        c.field == "error_rate"
                            && compare_value(error_rate as f64, &c.operator, &c.value)
                    })
                }
                AlertRuleType::ErrorCountExceeds => {
                    rule.conditions.iter().any(|c| {
                        c.field == "error_count"
                            && compare_value(error_count as f64, &c.operator, &c.value)
                    })
                }
                _ => false,
            };

            if matched {
                let msg = rule.message_template
                    .replace("{{error_rate}}", &format!("{:.2}", error_rate))
                    .replace("{{error_count}}", &error_count.to_string())
                    .replace("{{total_count}}", &total_count.to_string());

                let event = AlertEvent {
                    rule_name: rule.name.clone(),
                    severity: rule.severity.clone(),
                    message: msg,
                    timestamp: chrono::Local::now().to_rfc3339(),
                    matched_entry: None,
                    details: serde_json::json!({
                        "error_rate": error_rate,
                        "error_count": error_count,
                        "total_count": total_count,
                    }),
                };

                self.last_triggered.insert(rule.name.clone(), std::time::Instant::now());
                self.dispatch_notifications(rule, &event);
                triggered.push(event.clone());
                self.events.push(event);
            }
        }

        triggered
    }

    fn is_in_cooldown(&self, rule_name: &str, cooldown_secs: u64) -> bool {
        if cooldown_secs == 0 {
            return false;
        }
        if let Some(last) = self.last_triggered.get(rule_name) {
            last.elapsed().as_secs() < cooldown_secs
        } else {
            false
        }
    }

    fn matches_rule(&self, rule: &AlertRule, entry: &LogEntry) -> bool {
        match rule.rule_type {
            AlertRuleType::ErrorMatch => {
                entry.level.is_error_or_above() && rule.conditions.iter().all(|c| self.matches_condition(c, entry))
            }
            AlertRuleType::KeywordMatch => {
                rule.conditions.iter().all(|c| {
                    c.field == "message" && matches!(c.operator, ConditionOperator::Contains)
                        && entry.message.to_lowercase().contains(&c.value.to_lowercase())
                })
            }
            AlertRuleType::PatternMatch => {
                rule.conditions.iter().all(|c| {
                    if matches!(c.operator, ConditionOperator::Matches) {
                        let key = format!("{}-{}", rule.name, c.field);
                        if let Some(re) = self.compiled_regexes.get(&key) {
                            let text = self.get_field_value(&c.field, entry);
                            re.is_match(&text)
                        } else {
                            false
                        }
                    } else {
                        self.matches_condition(c, entry)
                    }
                })
            }
            AlertRuleType::StatusCodeMatch => {
                matches!(entry.source, LogSource::NginxAccess)
                    && rule.conditions.iter().all(|c| {
                        if c.field == "status" {
                            if let Some(status) = entry.fields.get("status").and_then(|v| v.as_u64()) {
                                if matches!(c.operator, ConditionOperator::Matches) {
                                    let key = format!("{}-{}", rule.name, c.field);
                                    if let Some(re) = self.compiled_regexes.get(&key) {
                                        re.is_match(&status.to_string())
                                    } else {
                                        false
                                    }
                                } else {
                                    compare_value(status as f64, &c.operator, &c.value)
                                }
                            } else {
                                false
                            }
                        } else {
                            self.matches_condition(c, entry)
                        }
                    })
            }
            AlertRuleType::ResponseTimeExceeds => {
                rule.conditions.iter().any(|c| {
                    if c.field == "request_time" {
                        if let Some(rt) = entry.fields.get("request_time").and_then(|v| v.as_f64()) {
                            compare_value(rt, &c.operator, &c.value)
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                })
            }
            AlertRuleType::AnomalyTrigger => false,
            _ => false,
        }
    }

    fn matches_condition(&self, condition: &AlertCondition, entry: &LogEntry) -> bool {
        let value = self.get_field_value(&condition.field, entry);
        match &condition.operator {
            ConditionOperator::Equals => value == condition.value,
            ConditionOperator::NotEquals => value != condition.value,
            ConditionOperator::Contains => value.to_lowercase().contains(&condition.value.to_lowercase()),
            ConditionOperator::GreaterThan => {
                if let (Ok(a), Ok(b)) = (value.parse::<f64>(), condition.value.parse::<f64>()) {
                    a > b
                } else {
                    false
                }
            }
            ConditionOperator::LessThan => {
                if let (Ok(a), Ok(b)) = (value.parse::<f64>(), condition.value.parse::<f64>()) {
                    a < b
                } else {
                    false
                }
            }
            ConditionOperator::GreaterThanOrEqual => {
                if let (Ok(a), Ok(b)) = (value.parse::<f64>(), condition.value.parse::<f64>()) {
                    a >= b
                } else {
                    false
                }
            }
            ConditionOperator::LessThanOrEqual => {
                if let (Ok(a), Ok(b)) = (value.parse::<f64>(), condition.value.parse::<f64>()) {
                    a <= b
                } else {
                    false
                }
            }
            ConditionOperator::Matches => {
                let key = format!("unknown-{}", condition.field);
                if let Some(re) = self.compiled_regexes.get(&key) {
                    re.is_match(&value)
                } else {
                    false
                }
            }
        }
    }

    fn get_field_value(&self, field: &str, entry: &LogEntry) -> String {
        match field {
            "level" => format!("{:?}", entry.level),
            "source" => entry.source.to_string(),
            "message" => entry.message.clone(),
            "raw_line" => entry.raw_line.clone(),
            _ => entry.fields.get(field)
                .and_then(|v| match v {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    other => Some(other.to_string()),
                })
                .unwrap_or_default(),
        }
    }

    fn create_event(&self, rule: &AlertRule, entry: &LogEntry) -> AlertEvent {
        let msg = rule.message_template
            .replace("{{message}}", &entry.message)
            .replace("{{level}}", &format!("{:?}", entry.level))
            .replace("{{source}}", &entry.source.to_string())
            .replace("{{timestamp}}", entry.timestamp.as_deref().unwrap_or("N/A"))
            .replace("{{uri}}", entry.fields.get("uri").and_then(|v| v.as_str()).unwrap_or("N/A"))
            .replace("{{status}}", &entry.fields.get("status").and_then(|v| v.as_u64()).unwrap_or(0).to_string())
            .replace("{{request_time}}", &entry.fields.get("request_time").and_then(|v| v.as_f64()).unwrap_or(0.0).to_string())
            .replace("{{remote_addr}}", entry.fields.get("remote_addr").and_then(|v| v.as_str()).unwrap_or("N/A"));

        AlertEvent {
            rule_name: rule.name.clone(),
            severity: rule.severity.clone(),
            message: msg,
            timestamp: chrono::Local::now().to_rfc3339(),
            matched_entry: Some(if entry.raw_line.len() > 500 { entry.raw_line[..500].to_string() } else { entry.raw_line.clone() }),
            details: serde_json::json!({
                "level": format!("{:?}", entry.level),
                "source": entry.source.to_string(),
            }),
        }
    }

    fn dispatch_notifications(&self, rule: &AlertRule, event: &AlertEvent) {
        let severity_str = format!("{:?}", event.severity);
        for channel in &rule.notifications {
            match channel {
                NotificationChannel::Console => {
                    let colored_msg = match event.severity {
                        Severity::Critical => event.message.on_red().white().bold(),
                        Severity::High => event.message.red().bold(),
                        Severity::Medium => event.message.yellow(),
                        Severity::Low => event.message.normal(),
                    };
                    eprintln!(
                        "\n{} [ALERT][{}] Rule='{}' {}",
                        "🚨".to_string(),
                        severity_str,
                        rule.name,
                        colored_msg,
                    );
                }
                NotificationChannel::File { path } => {
                    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                        let line = format!("[{}] [{}] [{}] {}\n", event.timestamp, severity_str, rule.name, event.message);
                        let _ = f.write_all(line.as_bytes());
                    }
                }
                NotificationChannel::Webhook { url, headers } => {
                    let payload = serde_json::json!({
                        "alert_name": rule.name,
                        "severity": severity_str,
                        "message": event.message,
                        "timestamp": event.timestamp,
                        "matched_entry": event.matched_entry,
                        "details": event.details,
                    });

                    match ureq::post(url) {
                        req => {
                            let mut req = req.header("Content-Type", "application/json");
                            for (k, v) in headers {
                                req = req.header(k, v);
                            }
                            let _ = req.send_json(&payload);
                        }
                    }
                }
                NotificationChannel::Command { cmd } => {
                    let expanded = cmd
                        .replace("{{message}}", &event.message.replace('"', "\\\""))
                        .replace("{{severity}}", &severity_str)
                        .replace("{{rule}}", &rule.name);
                    #[cfg(target_os = "windows")]
                    let _ = std::process::Command::new("cmd").args(["/C", &expanded]).spawn();
                    #[cfg(not(target_os = "windows"))]
                    let _ = std::process::Command::new("sh").args(["-c", &expanded]).spawn();
                }
            }
        }
    }

    pub fn events(&self) -> &[AlertEvent] {
        &self.events
    }

    pub fn take_events(&mut self) -> Vec<AlertEvent> {
        std::mem::take(&mut self.events)
    }
}

fn compare_value(actual: f64, operator: &ConditionOperator, expected: &str) -> bool {
    if let Ok(threshold) = expected.parse::<f64>() {
        match operator {
            ConditionOperator::GreaterThan => actual > threshold,
            ConditionOperator::LessThan => actual < threshold,
            ConditionOperator::GreaterThanOrEqual => actual >= threshold,
            ConditionOperator::LessThanOrEqual => actual <= threshold,
            ConditionOperator::Equals => (actual - threshold).abs() < f64::EPSILON,
            _ => false,
        }
    } else {
        false
    }
}
