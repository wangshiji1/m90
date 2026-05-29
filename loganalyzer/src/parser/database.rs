use crate::models::*;
use regex::Regex;
use std::sync::LazyLock;

static MYSQL_LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{6}\s+\d{2}:\d{2}:\d{2})\s+(?P<thread_id>\d+)\s+\[(?P<level>\w+)\]\s+(?P<message>.*)$"#
    ).unwrap()
});

static PG_LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\w+\s+\[(?P<thread_id>\d+)\]\s+(?P<level>LOG|ERROR|FATAL|WARNING|NOTICE|INFO|DEBUG\d*)\s*:\s+(?P<message>.*)$"#
    ).unwrap()
});

static MYSQL_SLOW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^#\s+Query_time:\s+(?P<query_time>[\d.]+)\s+Lock_time:\s+(?P<lock_time>[\d.]+)\s+Rows_sent:\s+(?P<rows_sent>\d+)\s+Rows_examined:\s+(?P<rows_examined>\d+)"#
    ).unwrap()
});

pub struct MysqlLogParser;

impl LogParser for MysqlLogParser {
    fn parse_line(&self, line: &str) -> Option<LogEntry> {
        if let Some(caps) = MYSQL_LOG_RE.captures(line) {
            let timestamp = caps.name("timestamp")?.as_str().to_string();
            let thread_id = caps.name("thread_id").map(|m| m.as_str().to_string());
            let level_str = caps.name("level")?.as_str().to_string();
            let message = caps.name("message")?.as_str().to_string();

            let is_query = message.trim_start().to_uppercase().starts_with("SELECT")
                || message.trim_start().to_uppercase().starts_with("INSERT")
                || message.trim_start().to_uppercase().starts_with("UPDATE")
                || message.trim_start().to_uppercase().starts_with("DELETE")
                || message.trim_start().to_uppercase().starts_with("CREATE")
                || message.trim_start().to_uppercase().starts_with("ALTER")
                || message.trim_start().to_uppercase().starts_with("DROP");

            return Some(LogEntry {
                timestamp: Some(timestamp.clone()),
                level: LogLevel::from_str(&level_str),
                source: LogSource::Mysql,
                message: message.clone(),
                raw_line: line.to_string(),
                fields: serde_json::to_value(&DbLogEntry {
                    timestamp,
                    level: level_str,
                    thread_id,
                    query: if is_query { Some(message.clone()) } else { None },
                    duration_ms: None,
                    message,
                    error_code: None,
                }).unwrap_or(serde_json::Value::Null),
            });
        }

        if let Some(caps) = MYSQL_SLOW_RE.captures(line) {
            let query_time: f64 = caps.name("query_time")
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0.0);

            return Some(LogEntry {
                timestamp: None,
                level: LogLevel::Warn,
                source: LogSource::Mysql,
                message: format!("Slow query detected: Query_time={}s", query_time),
                raw_line: line.to_string(),
                fields: serde_json::json!({
                    "query_time_seconds": query_time,
                    "type": "slow_query"
                }),
            });
        }

        Some(LogEntry {
            timestamp: None,
            level: LogLevel::Unknown("INFO".to_string()),
            source: LogSource::Mysql,
            message: line.to_string(),
            raw_line: line.to_string(),
            fields: serde_json::Value::Null,
        })
    }

    fn source(&self) -> LogSource {
        LogSource::Mysql
    }

    fn detect(&self, sample_lines: &[&str]) -> bool {
        let mut count = 0;
        for line in sample_lines {
            if MYSQL_LOG_RE.is_match(line) || MYSQL_SLOW_RE.is_match(line) {
                count += 1;
            }
        }
        count > 0
    }
}

pub struct PostgresqlLogParser;

impl LogParser for PostgresqlLogParser {
    fn parse_line(&self, line: &str) -> Option<LogEntry> {
        if let Some(caps) = PG_LOG_RE.captures(line) {
            let timestamp = caps.name("timestamp")?.as_str().to_string();
            let thread_id = caps.name("thread_id").map(|m| m.as_str().to_string());
            let level_str = caps.name("level")?.as_str().to_string();
            let message = caps.name("message")?.as_str().to_string();

            let duration = Self::extract_duration(&message);
            let error_code = Self::extract_error_code(&message);
            let is_query = message.contains("statement:") || message.contains("execute");

            return Some(LogEntry {
                timestamp: Some(timestamp.clone()),
                level: LogLevel::from_str(&level_str),
                source: LogSource::Postgresql,
                message: message.clone(),
                raw_line: line.to_string(),
                fields: serde_json::to_value(&DbLogEntry {
                    timestamp,
                    level: level_str.clone(),
                    thread_id,
                    query: if is_query { Some(message.clone()) } else { None },
                    duration_ms: duration,
                    message,
                    error_code,
                }).unwrap_or(serde_json::Value::Null),
            });
        }

        Some(LogEntry {
            timestamp: None,
            level: LogLevel::Unknown("INFO".to_string()),
            source: LogSource::Postgresql,
            message: line.to_string(),
            raw_line: line.to_string(),
            fields: serde_json::Value::Null,
        })
    }

    fn source(&self) -> LogSource {
        LogSource::Postgresql
    }

    fn detect(&self, sample_lines: &[&str]) -> bool {
        sample_lines.iter().any(|line| PG_LOG_RE.is_match(line))
    }
}

impl PostgresqlLogParser {
    fn extract_duration(message: &str) -> Option<f64> {
        let re = Regex::new(r"duration:\s+([\d.]+)\s+ms").ok()?;
        re.captures(message)
            .and_then(|caps| caps.get(1)?.as_str().parse().ok())
    }

    fn extract_error_code(message: &str) -> Option<String> {
        let re = Regex::new(r"SQL state:\s+(\w+)").ok()?;
        re.captures(message)
            .and_then(|caps| Some(caps.get(1)?.as_str().to_string()))
    }
}
