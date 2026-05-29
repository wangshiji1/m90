use crate::models::*;
use regex::Regex;
use std::sync::LazyLock;

static APP_LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Z]|[+-]\d{2}:?\d{2})?)\s+\[(?P<level>\w+)\]\s+(?:\[(?P<service>[^\]]+)\]\s+)?(?:\[(?P<trace_id>[^\]]+)\]\s+)?(?:\[(?P<span_id>[^\]]+)\]\s+)?(?P<message>.*)$"#
    ).unwrap()
});

static APP_LOG_NO_BRACKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Z]|[+-]\d{2}:?\d{2})?)\s+(?P<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+\[(?P<service>[^\]]+)\]\s+(?:\[(?P<trace_id>[^\]]+)\]\s+)?(?:\[(?P<span_id>[^\]]+)\]\s+)?(?P<message>.*)$"#
    ).unwrap()
});

static APP_LOG_SIMPLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+(?:(?P<service>\S+)\s+-\s+)?(?P<message>.*)$"#
    ).unwrap()
});

pub struct AppLogParser;

impl LogParser for AppLogParser {
    fn parse_line(&self, line: &str) -> Option<LogEntry> {
        let first_line = line.lines().next().unwrap_or(line);
        let full_line = line;

        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(first_line) {
            return self.parse_json_log(full_line, &json_val);
        }

        if let Some(caps) = APP_LOG_RE.captures(first_line) {
            return self.build_from_caps(full_line, first_line, &caps);
        }

        if let Some(caps) = APP_LOG_NO_BRACKET_RE.captures(first_line) {
            return self.build_from_caps(full_line, first_line, &caps);
        }

        if let Some(caps) = APP_LOG_SIMPLE_RE.captures(first_line) {
            return self.build_from_caps(full_line, first_line, &caps);
        }

        Some(LogEntry {
            timestamp: None,
            level: LogLevel::Unknown("INFO".to_string()),
            source: LogSource::AppService,
            message: full_line.to_string(),
            raw_line: full_line.to_string(),
            fields: serde_json::Value::Null,
        })
    }

    fn source(&self) -> LogSource {
        LogSource::AppService
    }

    fn detect(&self, sample_lines: &[&str]) -> bool {
        let mut json_count = 0;
        let mut structured_count = 0;

        for line in sample_lines {
            if serde_json::from_str::<serde_json::Value>(line).is_ok() {
                json_count += 1;
            } else if APP_LOG_RE.is_match(line) || APP_LOG_NO_BRACKET_RE.is_match(line) || APP_LOG_SIMPLE_RE.is_match(line) {
                structured_count += 1;
            }
        }

        json_count > 0 || structured_count > sample_lines.len() / 2
    }
}

impl AppLogParser {
    fn parse_json_log(&self, line: &str, json_val: &serde_json::Value) -> Option<LogEntry> {
        let obj = json_val.as_object()?;

        let timestamp = obj.get("timestamp")
            .or_else(|| obj.get("time"))
            .or_else(|| obj.get("@timestamp"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let level = obj.get("level")
            .or_else(|| obj.get("severity"))
            .or_else(|| obj.get("lvl"))
            .and_then(|v| v.as_str())
            .map(|s| LogLevel::from_str(s))
            .unwrap_or(LogLevel::Unknown("INFO".to_string()));

        let service = obj.get("service")
            .or_else(|| obj.get("app"))
            .or_else(|| obj.get("application"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let trace_id = obj.get("trace_id")
            .or_else(|| obj.get("traceId"))
            .or_else(|| obj.get("request_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let span_id = obj.get("span_id")
            .or_else(|| obj.get("spanId"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let message = obj.get("message")
            .or_else(|| obj.get("msg"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let extras = serde_json::Value::Object(
            obj.iter()
                .filter(|(k, _)| !matches!(k.as_str(), "timestamp" | "time" | "@timestamp" | "level" | "severity" | "lvl" | "service" | "app" | "application" | "trace_id" | "traceId" | "request_id" | "span_id" | "spanId" | "message" | "msg"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        );

        Some(LogEntry {
            timestamp,
            level,
            source: LogSource::AppService,
            message,
            raw_line: line.to_string(),
            fields: serde_json::to_value(&AppLogEntry {
                timestamp: String::new(),
                level: String::new(),
                service,
                trace_id,
                span_id,
                message: String::new(),
                extras,
            }).unwrap_or(serde_json::Value::Null),
        })
    }

    fn build_from_caps(&self, full_line: &str, first_line: &str, caps: &regex::Captures) -> Option<LogEntry> {
        let timestamp = caps.name("timestamp")?.as_str().to_string();
        let level_str = caps.name("level")?.as_str().to_string();
        let service = caps.name("service").map(|m| m.as_str().to_string());
        let trace_id = caps.name("trace_id").map(|m| m.as_str().to_string());
        let span_id = caps.name("span_id").map(|m| m.as_str().to_string());
        let message = caps.name("message")?.as_str().to_string();

        let full_message = if full_line.contains('\n') {
            let rest = &full_line[first_line.len()..];
            format!("{}{}", message, rest)
        } else {
            message
        };

        Some(LogEntry {
            timestamp: Some(timestamp.clone()),
            level: LogLevel::from_str(&level_str),
            source: LogSource::AppService,
            message: full_message.clone(),
            raw_line: full_line.to_string(),
            fields: serde_json::to_value(&AppLogEntry {
                timestamp,
                level: level_str,
                service,
                trace_id,
                span_id,
                message: full_message,
                extras: serde_json::Value::Null,
            }).unwrap_or(serde_json::Value::Null),
        })
    }
}
