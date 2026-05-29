pub mod nginx;
pub mod app;
pub mod database;

use crate::models::*;

pub struct ParserRegistry {
    parsers: Vec<Box<dyn LogParser>>,
}

impl ParserRegistry {
    pub fn new() -> Self {
        let parsers: Vec<Box<dyn LogParser>> = vec![
            Box::new(nginx::NginxAccessParser),
            Box::new(nginx::NginxErrorParser),
            Box::new(app::AppLogParser),
            Box::new(database::MysqlLogParser),
            Box::new(database::PostgresqlLogParser),
        ];
        Self { parsers }
    }

    pub fn detect_parser(&self, sample_lines: &[&str]) -> Option<&dyn LogParser> {
        for parser in &self.parsers {
            if parser.detect(sample_lines) {
                return Some(parser.as_ref());
            }
        }
        None
    }

    pub fn get_parser_by_source(&self, source: &LogSource) -> Option<&dyn LogParser> {
        for parser in &self.parsers {
            match (parser.source(), source) {
                (LogSource::NginxAccess, LogSource::NginxAccess) => return Some(parser.as_ref()),
                (LogSource::NginxError, LogSource::NginxError) => return Some(parser.as_ref()),
                (LogSource::AppService, LogSource::AppService) => return Some(parser.as_ref()),
                (LogSource::Mysql, LogSource::Mysql) => return Some(parser.as_ref()),
                (LogSource::Postgresql, LogSource::Postgresql) => return Some(parser.as_ref()),
                _ => continue,
            }
        }
        None
    }

    pub fn parse_line_auto(&self, line: &str, hint_source: Option<&LogSource>) -> Option<LogEntry> {
        if let Some(source) = hint_source {
            if let Some(parser) = self.get_parser_by_source(source) {
                if let Some(entry) = parser.parse_line(line) {
                    return Some(entry);
                }
            }
        }

        for parser in &self.parsers {
            if let Some(entry) = parser.parse_line(line) {
                return Some(entry);
            }
        }

        Some(LogEntry {
            timestamp: None,
            level: LogLevel::Unknown("INFO".to_string()),
            source: LogSource::Generic,
            message: line.to_string(),
            raw_line: line.to_string(),
            fields: serde_json::Value::Null,
        })
    }
}
