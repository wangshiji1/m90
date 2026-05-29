use crate::models::*;
use regex::Regex;

#[derive(Debug, Clone)]
pub struct FilterConfig {
    pub level: Option<Vec<LogLevel>>,
    pub source: Option<Vec<LogSource>>,
    pub time_start: Option<String>,
    pub time_end: Option<String>,
    pub keyword: Option<String>,
    pub keyword_regex: Option<String>,
    pub field_filter: Vec<FieldFilter>,
}

#[derive(Debug, Clone)]
pub struct FieldFilter {
    pub field: String,
    pub operator: FilterOp,
    pub value: String,
}

#[derive(Debug, Clone)]
pub enum FilterOp {
    Eq,
    Neq,
    Contains,
    Gt,
    Lt,
    Gte,
    Lte,
}

impl FilterConfig {
    pub fn new() -> Self {
        Self {
            level: None,
            source: None,
            time_start: None,
            time_end: None,
            keyword: None,
            keyword_regex: None,
            field_filter: Vec::new(),
        }
    }

    pub fn with_level(mut self, levels: Vec<LogLevel>) -> Self {
        self.level = Some(levels);
        self
    }

    pub fn with_source(mut self, sources: Vec<LogSource>) -> Self {
        self.source = Some(sources);
        self
    }

    pub fn with_time_range(mut self, start: Option<String>, end: Option<String>) -> Self {
        self.time_start = start;
        self.time_end = end;
        self
    }

    pub fn with_keyword(mut self, keyword: &str) -> Self {
        self.keyword = Some(keyword.to_string());
        self
    }

    pub fn with_regex(mut self, pattern: &str) -> Self {
        self.keyword_regex = Some(pattern.to_string());
        self
    }

    pub fn with_field_filter(mut self, filter: FieldFilter) -> Self {
        self.field_filter.push(filter);
        self
    }
}

pub struct LogFilter {
    config: FilterConfig,
    compiled_regex: Option<Regex>,
}

impl LogFilter {
    pub fn new(config: FilterConfig) -> anyhow::Result<Self> {
        let compiled_regex = match &config.keyword_regex {
            Some(pattern) => Some(Regex::new(pattern)?),
            None => None,
        };
        Ok(Self { config, compiled_regex })
    }

    pub fn matches(&self, entry: &LogEntry) -> bool {
        if !self.match_level(entry) {
            return false;
        }
        if !self.match_source(entry) {
            return false;
        }
        if !self.match_time(entry) {
            return false;
        }
        if !self.match_keyword(entry) {
            return false;
        }
        if !self.match_regex(entry) {
            return false;
        }
        if !self.match_fields(entry) {
            return false;
        }
        true
    }

    fn match_level(&self, entry: &LogEntry) -> bool {
        if let Some(ref levels) = self.config.level {
            levels.iter().any(|l| std::mem::discriminant(l) == std::mem::discriminant(&entry.level))
        } else {
            true
        }
    }

    fn match_source(&self, entry: &LogEntry) -> bool {
        if let Some(ref sources) = self.config.source {
            sources.iter().any(|s| std::mem::discriminant(s) == std::mem::discriminant(&entry.source))
        } else {
            true
        }
    }

    fn match_time(&self, entry: &LogEntry) -> bool {
        if self.config.time_start.is_none() && self.config.time_end.is_none() {
            return true;
        }
        let ts = match &entry.timestamp {
            Some(t) => t,
            None => return true,
        };

        if let Some(ref start) = self.config.time_start {
            if ts < start {
                return false;
            }
        }
        if let Some(ref end) = self.config.time_end {
            if ts > end {
                return false;
            }
        }
        true
    }

    fn match_keyword(&self, entry: &LogEntry) -> bool {
        if let Some(ref keyword) = self.config.keyword {
            let kw_lower = keyword.to_lowercase();
            entry.message.to_lowercase().contains(&kw_lower)
                || entry.raw_line.to_lowercase().contains(&kw_lower)
        } else {
            true
        }
    }

    fn match_regex(&self, entry: &LogEntry) -> bool {
        if let Some(ref re) = self.compiled_regex {
            re.is_match(&entry.raw_line) || re.is_match(&entry.message)
        } else {
            true
        }
    }

    fn match_fields(&self, entry: &LogEntry) -> bool {
        for filter in &self.config.field_filter {
            if !self.match_single_field(entry, filter) {
                return false;
            }
        }
        true
    }

    fn match_single_field(&self, entry: &LogEntry, filter: &FieldFilter) -> bool {
        let obj = match entry.fields.as_object() {
            Some(o) => o,
            None => return true,
        };

        let value = match obj.get(&filter.field) {
            Some(v) => v,
            None => return true,
        };

        let val_str = match value {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };

        match filter.operator {
            FilterOp::Eq => val_str == filter.value,
            FilterOp::Neq => val_str != filter.value,
            FilterOp::Contains => val_str.to_lowercase().contains(&filter.value.to_lowercase()),
            FilterOp::Gt => self.compare_numbers(&val_str, &filter.value, |a, b| a > b),
            FilterOp::Lt => self.compare_numbers(&val_str, &filter.value, |a, b| a < b),
            FilterOp::Gte => self.compare_numbers(&val_str, &filter.value, |a, b| a >= b),
            FilterOp::Lte => self.compare_numbers(&val_str, &filter.value, |a, b| a <= b),
        }
    }

    fn compare_numbers<F>(&self, a: &str, b: &str, cmp: F) -> bool
    where
        F: Fn(f64, f64) -> bool,
    {
        let a_num: f64 = match a.parse() {
            Ok(n) => n,
            Err(_) => return false,
        };
        let b_num: f64 = match b.parse() {
            Ok(n) => n,
            Err(_) => return false,
        };
        cmp(a_num, b_num)
    }
}

pub struct SearchEngine;

impl SearchEngine {
    pub fn search(entries: &[LogEntry], query: &str, case_sensitive: bool) -> Vec<usize> {
        let query_lower = query.to_lowercase();
        entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                if case_sensitive {
                    entry.message.contains(query) || entry.raw_line.contains(query)
                } else {
                    entry.message.to_lowercase().contains(&query_lower)
                        || entry.raw_line.to_lowercase().contains(&query_lower)
                }
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn search_regex(entries: &[LogEntry], pattern: &str) -> anyhow::Result<Vec<usize>> {
        let re = Regex::new(pattern)?;
        Ok(entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| re.is_match(&entry.raw_line) || re.is_match(&entry.message))
            .map(|(i, _)| i)
            .collect())
    }

    pub fn search_field(entries: &[LogEntry], field: &str, value: &str) -> Vec<usize> {
        entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry
                    .fields
                    .get(field)
                    .and_then(|v| v.as_str())
                    .map(|s| s.contains(value))
                    .unwrap_or(false)
            })
            .map(|(i, _)| i)
            .collect()
    }
}
