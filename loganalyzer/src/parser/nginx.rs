use crate::models::*;
use regex::Regex;
use std::sync::LazyLock;

static NGINX_ACCESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<remote_addr>\S+)\s+-\s+(?P<remote_user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<uri>\S+)\s+(?P<protocol>[^"]+)"\s+(?P<status>\d{3})\s+(?P<body_bytes_sent>\d+)\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"(?:\s+"(?P<upstream_addr>[^"]*)")?(?:\s+(?P<request_time>[\d.]+))?"#
    ).unwrap()
});

static NGINX_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+(?P<pid>\d+)\#(?P<tid>\d+):\s+(?:\*(?P<connection>\d+))?\s*(?P<message>.*)$"#
    ).unwrap()
});

static NGINX_ERROR_RE_ALT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+(?P<pid>\d+)\#(?P<tid>\d+):\s+\*(?P<connection>\d+)\s+(?P<message>.*)$"#
    ).unwrap()
});

pub struct NginxAccessParser;

impl LogParser for NginxAccessParser {
    fn parse_line(&self, line: &str) -> Option<LogEntry> {
        let caps = NGINX_ACCESS_RE.captures(line)?;

        let remote_addr = caps.name("remote_addr")?.as_str().to_string();
        let remote_user = match caps.name("remote_user") {
            Some(m) if m.as_str() == "-" => None,
            Some(m) => Some(m.as_str().to_string()),
            None => None,
        };
        let timestamp = caps.name("timestamp")?.as_str().to_string();
        let method = caps.name("method")?.as_str().to_string();
        let uri = caps.name("uri")?.as_str().to_string();
        let protocol = caps.name("protocol")?.as_str().to_string();
        let status: u16 = caps.name("status")?.as_str().parse().ok()?;
        let body_bytes_sent: u64 = caps.name("body_bytes_sent")?.as_str().parse().ok()?;
        let referer = match caps.name("referer") {
            Some(m) if m.as_str() == "-" || m.as_str().is_empty() => None,
            Some(m) => Some(m.as_str().to_string()),
            None => None,
        };
        let user_agent = match caps.name("user_agent") {
            Some(m) if m.as_str() == "-" => None,
            Some(m) => Some(m.as_str().to_string()),
            None => None,
        };
        let upstream_addr = match caps.name("upstream_addr") {
            Some(m) if m.as_str() == "-" || m.as_str().is_empty() => None,
            Some(m) => Some(m.as_str().to_string()),
            None => None,
        };
        let request_time = caps.name("request_time").and_then(|m| m.as_str().parse().ok());

        let entry = NginxAccessEntry {
            remote_addr,
            remote_user,
            timestamp: timestamp.clone(),
            method,
            uri: uri.clone(),
            protocol,
            status,
            body_bytes_sent,
            referer,
            user_agent,
            upstream_addr,
            request_time,
        };

        let level = if status >= 500 {
            LogLevel::Error
        } else if status >= 400 {
            LogLevel::Warn
        } else {
            LogLevel::Info
        };

        let message = format!("{} {} -> {}", entry.method, entry.uri, status);

        Some(LogEntry {
            timestamp: Some(timestamp),
            level,
            source: LogSource::NginxAccess,
            message,
            raw_line: line.to_string(),
            fields: serde_json::to_value(&entry).unwrap_or(serde_json::Value::Null),
        })
    }

    fn source(&self) -> LogSource {
        LogSource::NginxAccess
    }

    fn detect(&self, sample_lines: &[&str]) -> bool {
        sample_lines.iter().any(|line| NGINX_ACCESS_RE.is_match(line))
    }
}

pub struct NginxErrorParser;

impl LogParser for NginxErrorParser {
    fn parse_line(&self, line: &str) -> Option<LogEntry> {
        if let Some(caps) = NGINX_ERROR_RE.captures(line) {
            return self.build_entry(line, &caps);
        }
        if let Some(caps) = NGINX_ERROR_RE_ALT.captures(line) {
            return self.build_entry(line, &caps);
        }
        None
    }

    fn source(&self) -> LogSource {
        LogSource::NginxError
    }

    fn detect(&self, sample_lines: &[&str]) -> bool {
        sample_lines.iter().any(|line| {
            NGINX_ERROR_RE.is_match(line) || NGINX_ERROR_RE_ALT.is_match(line)
        })
    }
}

impl NginxErrorParser {
    fn build_entry(&self, line: &str, caps: &regex::Captures) -> Option<LogEntry> {
        let timestamp = caps.name("timestamp")?.as_str().to_string();
        let level_str = caps.name("level")?.as_str().to_string();
        let pid = caps.name("pid").map(|m| m.as_str().to_string());
        let tid = caps.name("tid").map(|m| m.as_str().to_string());
        let connection = caps.name("connection").map(|m| m.as_str().to_string());
        let message = caps.name("message")?.as_str().to_string();

        let entry = NginxErrorEntry {
            timestamp: timestamp.clone(),
            level: level_str.clone(),
            pid,
            tid,
            connection,
            message: message.clone(),
        };

        Some(LogEntry {
            timestamp: Some(timestamp),
            level: LogLevel::from_str(&level_str),
            source: LogSource::NginxError,
            message,
            raw_line: line.to_string(),
            fields: serde_json::to_value(&entry).unwrap_or(serde_json::Value::Null),
        })
    }
}
