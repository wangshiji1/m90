use crate::alert::{AlertConfig, AlertRuleType, AlertCondition, ConditionOperator, NotificationChannel, AlertRule};
use crate::analyzer::{AnomalyDetector, Severity};
use crate::filter::FilterConfig;
use crate::models::LogLevel;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTemplate {
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: Option<String>,
    pub created_at: Option<String>,
    pub anomaly_rules: AnomalyRuleSet,
    pub alert_rules: AlertRuleSet,
    pub filter_rules: FilterRuleSet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyRuleSet {
    pub error_rate_threshold: f64,
    pub spike_factor: f64,
    pub slow_threshold_ms: f64,
    pub repeat_threshold: usize,
}

impl Default for AnomalyRuleSet {
    fn default() -> Self {
        Self {
            error_rate_threshold: 10.0,
            spike_factor: 3.0,
            slow_threshold_ms: 5000.0,
            repeat_threshold: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRuleSet {
    pub enabled: bool,
    pub default_cooldown_secs: u64,
    pub rules: Vec<AlertRule>,
}

impl Default for AlertRuleSet {
    fn default() -> Self {
        Self {
            enabled: true,
            default_cooldown_secs: 60,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterRuleSet {
    pub levels: Option<Vec<String>>,
    pub sources: Option<Vec<String>>,
    pub keywords: Option<Vec<String>>,
    pub exclude_patterns: Option<Vec<String>>,
    pub time_range: Option<TimeRangeRule>,
}

impl Default for FilterRuleSet {
    fn default() -> Self {
        Self {
            levels: None,
            sources: None,
            keywords: None,
            exclude_patterns: None,
            time_range: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRangeRule {
    pub start: Option<String>,
    pub end: Option<String>,
}

impl RuleTemplate {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            author: None,
            created_at: Some(chrono::Local::now().to_rfc3339()),
            anomaly_rules: AnomalyRuleSet::default(),
            alert_rules: AlertRuleSet::default(),
            filter_rules: FilterRuleSet::default(),
        }
    }

    pub fn with_description(mut self, desc: &str) -> Self {
        self.description = desc.to_string();
        self
    }

    pub fn with_author(mut self, author: &str) -> Self {
        self.author = Some(author.to_string());
        self
    }

    pub fn preset_web_ops() -> Self {
        let mut template = Self::new("web-ops-default");
        template.description = "Web service operations default rules".to_string();

        template.anomaly_rules = AnomalyRuleSet {
            error_rate_threshold: 5.0,
            spike_factor: 3.0,
            slow_threshold_ms: 3000.0,
            repeat_threshold: 5,
        };

        template.alert_rules = AlertRuleSet {
            enabled: true,
            default_cooldown_secs: 60,
            rules: vec![
                AlertRule {
                    name: "fatal-alert".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::ErrorMatch,
                    conditions: vec![AlertCondition {
                        field: "level".to_string(),
                        operator: ConditionOperator::Equals,
                        value: "Fatal".to_string(),
                    }],
                    cooldown_secs: 0,
                    severity: Severity::Critical,
                    message_template: "FATAL: {{message}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
                AlertRule {
                    name: "5xx-spike".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::StatusCodeMatch,
                    conditions: vec![AlertCondition {
                        field: "status".to_string(),
                        operator: ConditionOperator::Matches,
                        value: "5\\d{2}".to_string(),
                    }],
                    cooldown_secs: 30,
                    severity: Severity::High,
                    message_template: "5xx on {{uri}} from {{remote_addr}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
                AlertRule {
                    name: "slow-api".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::ResponseTimeExceeds,
                    conditions: vec![AlertCondition {
                        field: "request_time".to_string(),
                        operator: ConditionOperator::GreaterThan,
                        value: "3.0".to_string(),
                    }],
                    cooldown_secs: 120,
                    severity: Severity::Medium,
                    message_template: "Slow {{request_time}}s on {{uri}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
            ],
        };

        template.filter_rules = FilterRuleSet {
            levels: Some(vec!["ERROR".to_string(), "WARN".to_string(), "FATAL".to_string()]),
            sources: None,
            keywords: None,
            exclude_patterns: Some(vec!["health check".to_string(), "/ping".to_string()]),
            time_range: None,
        };

        template
    }

    pub fn preset_database_ops() -> Self {
        let mut template = Self::new("database-ops-default");
        template.description = "Database operations monitoring rules".to_string();

        template.anomaly_rules = AnomalyRuleSet {
            error_rate_threshold: 3.0,
            spike_factor: 2.5,
            slow_threshold_ms: 10000.0,
            repeat_threshold: 3,
        };

        template.alert_rules = AlertRuleSet {
            enabled: true,
            default_cooldown_secs: 300,
            rules: vec![
                AlertRule {
                    name: "db-connection-fail".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::KeywordMatch,
                    conditions: vec![AlertCondition {
                        field: "message".to_string(),
                        operator: ConditionOperator::Contains,
                        value: "Connection refused".to_string(),
                    }],
                    cooldown_secs: 60,
                    severity: Severity::Critical,
                    message_template: "DB connection failure: {{message}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
                AlertRule {
                    name: "slow-query".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::ResponseTimeExceeds,
                    conditions: vec![AlertCondition {
                        field: "duration_ms".to_string(),
                        operator: ConditionOperator::GreaterThan,
                        value: "10000".to_string(),
                    }],
                    cooldown_secs: 300,
                    severity: Severity::High,
                    message_template: "Slow query {{duration_ms}}ms".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
            ],
        };

        template
    }

    pub fn preset_security_audit() -> Self {
        let mut template = Self::new("security-audit");
        template.description = "Security audit and threat detection rules".to_string();

        template.anomaly_rules = AnomalyRuleSet {
            error_rate_threshold: 15.0,
            spike_factor: 2.0,
            slow_threshold_ms: 10000.0,
            repeat_threshold: 5,
        };

        template.alert_rules = AlertRuleSet {
            enabled: true,
            default_cooldown_secs: 30,
            rules: vec![
                AlertRule {
                    name: "path-scanning".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::KeywordMatch,
                    conditions: vec![AlertCondition {
                        field: "message".to_string(),
                        operator: ConditionOperator::Contains,
                        value: "scanning".to_string(),
                    }],
                    cooldown_secs: 60,
                    severity: Severity::High,
                    message_template: "Path scanning detected: {{message}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
                AlertRule {
                    name: "auth-failure-burst".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::KeywordMatch,
                    conditions: vec![AlertCondition {
                        field: "message".to_string(),
                        operator: ConditionOperator::Contains,
                        value: "Authentication failed".to_string(),
                    }],
                    cooldown_secs: 30,
                    severity: Severity::High,
                    message_template: "Auth failure: {{message}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
                AlertRule {
                    name: "403-forbidden".to_string(),
                    enabled: true,
                    rule_type: AlertRuleType::StatusCodeMatch,
                    conditions: vec![AlertCondition {
                        field: "status".to_string(),
                        operator: ConditionOperator::Equals,
                        value: "403".to_string(),
                    }],
                    cooldown_secs: 60,
                    severity: Severity::Medium,
                    message_template: "Forbidden access from {{remote_addr}} to {{uri}}".to_string(),
                    notifications: vec![NotificationChannel::Console],
                },
            ],
        };

        template.filter_rules = FilterRuleSet {
            levels: Some(vec!["ERROR".to_string(), "WARN".to_string(), "FATAL".to_string()]),
            sources: Some(vec!["Nginx-Access".to_string(), "Nginx-Error".to_string()]),
            keywords: None,
            exclude_patterns: None,
            time_range: None,
        };

        template
    }

    pub fn export_to_file(&self, path: &str) -> anyhow::Result<()> {
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    pub fn import_from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let template: RuleTemplate = serde_json::from_str(&content)?;
        Ok(template)
    }

    pub fn build_anomaly_detector(&self) -> AnomalyDetector {
        AnomalyDetector::new()
            .with_error_rate_threshold(self.anomaly_rules.error_rate_threshold)
            .with_spike_factor(self.anomaly_rules.spike_factor)
            .with_slow_threshold(self.anomaly_rules.slow_threshold_ms)
    }

    pub fn build_alert_config(&self) -> AlertConfig {
        AlertConfig {
            rules: self.alert_rules.rules.clone(),
        }
    }

    pub fn build_filter_config(&self) -> FilterConfig {
        let mut config = FilterConfig::new();

        if let Some(ref levels) = self.filter_rules.levels {
            let parsed: Vec<LogLevel> = levels.iter().map(|l| LogLevel::from_str(l)).collect();
            config = config.with_level(parsed);
        }

        if let Some(ref start) = self.filter_rules.time_range {
            if start.start.is_some() || start.end.is_some() {
                config = config.with_time_range(start.start.clone(), start.end.clone());
            }
        }

        if let Some(ref keywords) = self.filter_rules.keywords {
            if let Some(first) = keywords.first() {
                config = config.with_keyword(first);
            }
        }

        config
    }

    pub fn list_presets() -> Vec<(&'static str, &'static str)> {
        vec![
            ("web-ops-default", "Web service operations monitoring"),
            ("database-ops-default", "Database operations monitoring"),
            ("security-audit", "Security audit and threat detection"),
        ]
    }

    pub fn get_preset(name: &str) -> Option<Self> {
        match name {
            "web-ops-default" => Some(Self::preset_web_ops()),
            "database-ops-default" => Some(Self::preset_database_ops()),
            "security-audit" => Some(Self::preset_security_audit()),
            _ => None,
        }
    }
}
