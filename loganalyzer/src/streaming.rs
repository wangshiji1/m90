use crate::analyzer::{AnomalyDetector, AnomalyReport, ErrorAggregation, ErrorAggregator};
use crate::filter::{FilterConfig, LogFilter};
use crate::models::LogEntry;
use crate::parser::ParserRegistry;
use crate::models::LogSource;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamStats {
    pub total_lines: usize,
    pub parsed_entries: usize,
    pub skipped_lines: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub memory_peak_bytes: usize,
    pub processing_time_ms: u64,
}

impl Default for StreamStats {
    fn default() -> Self {
        Self {
            total_lines: 0,
            parsed_entries: 0,
            skipped_lines: 0,
            error_count: 0,
            warning_count: 0,
            memory_peak_bytes: 0,
            processing_time_ms: 0,
        }
    }
}

pub struct StreamAccumulator {
    error_agg: ErrorAggregator,
    partial_error_agg: Option<ErrorAggregation>,
    anomaly_detector: AnomalyDetector,
    entries_buffer: Vec<LogEntry>,
    buffer_size: usize,
    all_errors: Vec<LogEntry>,
    all_sources: std::collections::HashSet<String>,
    hour_counts: HashMap<String, (usize, usize)>,
    stats: StreamStats,
    start_time: std::time::Instant,
    filter: Option<LogFilter>,
    source_hint: Option<LogSource>,
    top_entries: Vec<LogEntry>,
    max_top_entries: usize,
}

impl StreamAccumulator {
    pub fn new(
        filter_config: Option<FilterConfig>,
        anomaly_detector: AnomalyDetector,
        source_hint: Option<LogSource>,
    ) -> anyhow::Result<Self> {
        let filter = if let Some(config) = filter_config {
            Some(LogFilter::new(config)?)
        } else {
            None
        };

        Ok(Self {
            error_agg: ErrorAggregator,
            partial_error_agg: None,
            anomaly_detector,
            entries_buffer: Vec::with_capacity(1000),
            buffer_size: 1000,
            all_errors: Vec::new(),
            all_sources: std::collections::HashSet::new(),
            hour_counts: HashMap::new(),
            stats: StreamStats::default(),
            start_time: std::time::Instant::now(),
            filter,
            source_hint,
            top_entries: Vec::new(),
            max_top_entries: 20,
        })
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size;
        self.entries_buffer = Vec::with_capacity(size);
        self
    }

    pub fn consume(&mut self, entry: LogEntry) {
        self.stats.parsed_entries += 1;

        if let Some(ref filter) = self.filter {
            if !filter.matches(&entry) {
                return;
            }
        }

        self.all_sources.insert(entry.source.to_string());

        if matches!(entry.level, crate::models::LogLevel::Error) {
            self.stats.error_count += 1;
            self.all_errors.push(entry.clone());
        } else if matches!(entry.level, crate::models::LogLevel::Warn) {
            self.stats.warning_count += 1;
        }

        if entry.level.is_error_or_above() {
            if self.top_entries.len() < self.max_top_entries {
                self.top_entries.push(entry.clone());
            }
        }

        if let Some(ref ts) = entry.timestamp {
            if ts.len() >= 13 {
                let hour_key = ts[..13].to_string();
                let data = self.hour_counts.entry(hour_key).or_insert((0, 0));
                data.0 += 1;
                if entry.level.is_error_or_above() {
                    data.1 += 1;
                }
            }
        }

        self.entries_buffer.push(entry);

        if self.entries_buffer.len() >= self.buffer_size {
            self.process_buffer();
        }
    }

    fn process_buffer(&mut self) {
        let current_peak = self.entries_buffer.iter()
            .map(|e| e.raw_line.len() + e.message.len())
            .sum::<usize>();
        if current_peak > self.stats.memory_peak_bytes {
            self.stats.memory_peak_bytes = current_peak;
        }

        let buffer_agg = ErrorAggregator::aggregate(&self.entries_buffer);

        self.partial_error_agg = match self.partial_error_agg.take() {
            Some(mut existing) => {
                existing.total_errors += buffer_agg.total_errors;
                existing.total_fatal += buffer_agg.total_fatal;
                existing.error_rate = if self.stats.parsed_entries > 0 {
                    existing.total_errors as f64 / self.stats.parsed_entries as f64 * 100.0
                } else {
                    0.0
                };
                for (k, v) in buffer_agg.errors_by_source {
                    *existing.errors_by_source.entry(k).or_insert(0) += v;
                }
                for (k, v) in buffer_agg.errors_by_hour {
                    *existing.errors_by_hour.entry(k).or_insert(0) += v;
                }
                existing.top_error_messages.extend(buffer_agg.top_error_messages);
                existing.top_error_messages.sort_by(|a, b| b.1.cmp(&a.1));
                existing.top_error_messages.truncate(10);
                existing.error_patterns.extend(buffer_agg.error_patterns);
                existing.error_patterns.sort_by(|a, b| b.count.cmp(&a.count));
                Some(existing)
            }
            None => Some(buffer_agg),
        };

        self.entries_buffer.clear();
    }

    pub fn finish(&mut self) -> (ErrorAggregation, AnomalyReport, StreamStats) {
        if !self.entries_buffer.is_empty() {
            self.process_buffer();
        }

        let final_error_agg = self.partial_error_agg.take().unwrap_or_else(|| {
            ErrorAggregator::aggregate(&self.all_errors)
        });

        let mut all_entries: Vec<LogEntry> = Vec::new();
        all_entries.extend(self.all_errors.clone());
        all_entries.extend(self.entries_buffer.clone());

        let anomaly_report = self.anomaly_detector.detect(&all_entries);

        self.stats.processing_time_ms = self.start_time.elapsed().as_millis() as u64;
        self.stats.total_lines = self.stats.parsed_entries;

        (final_error_agg, anomaly_report, self.stats.clone())
    }

    pub fn sources(&self) -> Vec<String> {
        self.all_sources.iter().cloned().collect()
    }

    pub fn top_entries(&self) -> &[LogEntry] {
        &self.top_entries
    }

    pub fn stats(&self) -> &StreamStats {
        &self.stats
    }
}

pub struct StreamingLogProcessor {
    registry: ParserRegistry,
    source_hint: Option<LogSource>,
    batch_size: usize,
    max_stack_lines: usize,
    multiline_enabled: bool,
}

impl StreamingLogProcessor {
    pub fn new(source_hint: Option<LogSource>) -> Self {
        Self {
            registry: ParserRegistry::new(),
            source_hint,
            batch_size: 1000,
            max_stack_lines: 200,
            multiline_enabled: true,
        }
    }

    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size;
        self
    }

    pub fn with_max_stack_lines(mut self, max: usize) -> Self {
        self.max_stack_lines = max;
        self
    }

    pub fn with_multiline(mut self, enabled: bool) -> Self {
        self.multiline_enabled = enabled;
        self
    }

    pub fn process_file<P, F>(
        &self,
        path: P,
        accumulator: &mut StreamAccumulator,
        mut progress_cb: F,
    ) -> anyhow::Result<usize>
    where
        P: AsRef<Path>,
        F: FnMut(usize),
    {
        let file = std::fs::File::open(path)?;
        let file_size = file.metadata()?.len();
        let reader = BufReader::with_capacity(1024 * 1024, file);

        let pb = ProgressBar::new(file_size);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})",
            )
            .unwrap()
            .progress_chars("#>-"),
        );

        let mut line_buf = String::new();
        let mut reader = reader;
        let mut bytes_processed: usize = 0;
        let mut lines_processed: usize = 0;

        if self.multiline_enabled {
            let mut line_reader = crate::source::multiline::MultiLineReader::new(&mut reader)
                .with_max_stack_lines(self.max_stack_lines);

            while let Some(raw_line) = line_reader.next_line()? {
                bytes_processed += raw_line.len();
                lines_processed += 1;
                accumulator.stats.total_lines += 1;

                if let Some(entry) = self.registry.parse_line_auto(&raw_line, self.source_hint.as_ref()) {
                    accumulator.consume(entry);
                } else {
                    accumulator.stats.skipped_lines += 1;
                }

                if lines_processed % 1000 == 0 {
                    pb.set_position(bytes_processed as u64);
                    progress_cb(lines_processed);
                }
            }
        } else {
            loop {
                line_buf.clear();
                let bytes_read = reader.read_line(&mut line_buf)?;
                if bytes_read == 0 {
                    break;
                }
                let raw_line = line_buf.trim_end_matches(|c| c == '\n' || c == '\r').to_string();
                bytes_processed += raw_line.len();
                lines_processed += 1;
                accumulator.stats.total_lines += 1;

                if let Some(entry) = self.registry.parse_line_auto(&raw_line, self.source_hint.as_ref()) {
                    accumulator.consume(entry);
                } else {
                    accumulator.stats.skipped_lines += 1;
                }

                if lines_processed % 1000 == 0 {
                    pb.set_position(bytes_processed as u64);
                    progress_cb(lines_processed);
                }
            }
        }

        pb.finish_and_clear();
        progress_cb(lines_processed);

        Ok(lines_processed)
    }
}

pub fn generate_streaming_report(
    error_agg: ErrorAggregation,
    anomaly: AnomalyReport,
    stats: StreamStats,
    sources: Vec<String>,
    source_files: Vec<String>,
    top_entries: &[LogEntry],
) -> crate::report::AnalysisReport {
    use crate::report::{ReportMetadata, ReportSummary, LogEntrySummary};

    let now = chrono::Local::now();

    let metadata = ReportMetadata {
        tool: "loganalyzer".to_string(),
        version: "0.1.0".to_string(),
        generated_at: now.to_rfc3339(),
        source_files,
        total_entries: stats.total_lines,
    };

    let summary = ReportSummary {
        total_lines: stats.total_lines,
        parsed_entries: stats.parsed_entries,
        error_count: stats.error_count,
        warning_count: stats.warning_count,
        error_rate: error_agg.error_rate,
        risk_score: anomaly.risk_score,
        anomaly_count: anomaly.anomalies.len(),
        sources,
    };

    let top_entry_summaries: Vec<LogEntrySummary> = top_entries
        .iter()
        .map(|e| LogEntrySummary {
            timestamp: e.timestamp.clone(),
            level: format!("{:?}", e.level),
            source: e.source.to_string(),
            message: if e.message.len() > 200 {
                e.message[..200].to_string()
            } else {
                e.message.clone()
            },
        })
        .collect();

    crate::report::AnalysisReport {
        metadata,
        summary,
        error_aggregation: error_agg,
        anomaly_report: anomaly,
        top_entries: top_entry_summaries,
    }
}
