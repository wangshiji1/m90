use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Unknown(String),
}

impl LogLevel {
    pub fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "TRACE" => LogLevel::Trace,
            "DEBUG" => LogLevel::Debug,
            "INFO" | "NOTICE" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" | "ERR" | "CRIT" | "ALERT" => LogLevel::Error,
            "FATAL" | "EMERG" => LogLevel::Fatal,
            other => LogLevel::Unknown(other.to_string()),
        }
    }

    pub fn is_error_or_above(&self) -> bool {
        matches!(self, LogLevel::Error | LogLevel::Fatal)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LogSource {
    NginxAccess,
    NginxError,
    AppService,
    Mysql,
    Postgresql,
    Generic,
}

impl std::fmt::Display for LogSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogSource::NginxAccess => write!(f, "Nginx-Access"),
            LogSource::NginxError => write!(f, "Nginx-Error"),
            LogSource::AppService => write!(f, "App-Service"),
            LogSource::Mysql => write!(f, "MySQL"),
            LogSource::Postgresql => write!(f, "PostgreSQL"),
            LogSource::Generic => write!(f, "Generic"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: Option<String>,
    pub level: LogLevel,
    pub source: LogSource,
    pub message: String,
    pub raw_line: String,
    pub fields: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxAccessEntry {
    pub remote_addr: String,
    pub remote_user: Option<String>,
    pub timestamp: String,
    pub method: String,
    pub uri: String,
    pub protocol: String,
    pub status: u16,
    pub body_bytes_sent: u64,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
    pub upstream_addr: Option<String>,
    pub request_time: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxErrorEntry {
    pub timestamp: String,
    pub level: String,
    pub pid: Option<String>,
    pub tid: Option<String>,
    pub connection: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppLogEntry {
    pub timestamp: String,
    pub level: String,
    pub service: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub message: String,
    pub extras: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbLogEntry {
    pub timestamp: String,
    pub level: String,
    pub thread_id: Option<String>,
    pub query: Option<String>,
    pub duration_ms: Option<f64>,
    pub message: String,
    pub error_code: Option<String>,
}

pub trait LogParser: Send + Sync {
    fn parse_line(&self, line: &str) -> Option<LogEntry>;
    fn source(&self) -> LogSource;
    fn detect(&self, sample_lines: &[&str]) -> bool;
}
