use crate::analyzer::{AnomalyReport, ErrorAggregation};
use crate::models::LogEntry;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct AnalysisReport {
    pub metadata: ReportMetadata,
    pub summary: ReportSummary,
    pub error_aggregation: ErrorAggregation,
    pub anomaly_report: AnomalyReport,
    pub top_entries: Vec<LogEntrySummary>,
}

#[derive(Debug, Serialize)]
pub struct ReportMetadata {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub source_files: Vec<String>,
    pub total_entries: usize,
}

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    pub total_lines: usize,
    pub parsed_entries: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub error_rate: f64,
    pub risk_score: f64,
    pub anomaly_count: usize,
    pub sources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LogEntrySummary {
    pub timestamp: Option<String>,
    pub level: String,
    pub source: String,
    pub message: String,
}

pub enum ReportFormat {
    Json,
    Text,
    Markdown,
}

impl std::str::FromStr for ReportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "json" => Ok(ReportFormat::Json),
            "text" => Ok(ReportFormat::Text),
            "markdown" | "md" => Ok(ReportFormat::Markdown),
            _ => Err(format!("Unknown report format: {}", s)),
        }
    }
}

pub struct ReportGenerator;

impl ReportGenerator {
    pub fn generate(
        entries: &[LogEntry],
        error_agg: ErrorAggregation,
        anomaly: AnomalyReport,
        source_files: &[String],
    ) -> AnalysisReport {
        let error_count = entries.iter().filter(|e| matches!(e.level, crate::models::LogLevel::Error)).count();
        let warning_count = entries.iter().filter(|e| matches!(e.level, crate::models::LogLevel::Warn)).count();

        let mut sources = std::collections::HashSet::new();
        for entry in entries {
            sources.insert(entry.source.to_string());
        }

        let top_entries: Vec<LogEntrySummary> = entries
            .iter()
            .filter(|e| e.level.is_error_or_above())
            .take(20)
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

        let now = chrono::Local::now();
        let metadata = ReportMetadata {
            tool: "loganalyzer".to_string(),
            version: "0.1.0".to_string(),
            generated_at: now.to_rfc3339(),
            source_files: source_files.to_vec(),
            total_entries: entries.len(),
        };

        let summary = ReportSummary {
            total_lines: entries.len(),
            parsed_entries: entries.len(),
            error_count,
            warning_count,
            error_rate: error_agg.error_rate,
            risk_score: anomaly.risk_score,
            anomaly_count: anomaly.anomalies.len(),
            sources: sources.into_iter().collect(),
        };

        AnalysisReport {
            metadata,
            summary,
            error_aggregation: error_agg,
            anomaly_report: anomaly,
            top_entries,
        }
    }

    pub fn format_report(report: &AnalysisReport, format: ReportFormat) -> String {
        match format {
            ReportFormat::Json => Self::format_json(report),
            ReportFormat::Text => Self::format_text(report),
            ReportFormat::Markdown => Self::format_markdown(report),
        }
    }

    fn format_json(report: &AnalysisReport) -> String {
        serde_json::to_string_pretty(report).unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
    }

    fn format_text(report: &AnalysisReport) -> String {
        let mut output = String::new();

        output.push_str(&format!("{}\n", "=".repeat(60)));
        output.push_str("  LOG ANALYSIS REPORT\n");
        output.push_str(&format!("{}\n\n", "=".repeat(60)));

        output.push_str(&format!("Generated: {}\n", report.metadata.generated_at));
        output.push_str(&format!("Tool: {} v{}\n", report.metadata.tool, report.metadata.version));
        output.push_str(&format!("Source Files: {}\n", report.metadata.source_files.join(", ")));
        output.push_str(&format!("Total Entries: {}\n\n", report.metadata.total_entries));

        output.push_str(&format!("{}\n", "-".repeat(40)));
        output.push_str("  SUMMARY\n");
        output.push_str(&format!("{}\n", "-".repeat(40)));
        output.push_str(&format!("  Total Lines:     {}\n", report.summary.total_lines));
        output.push_str(&format!("  Errors:          {}\n", report.summary.error_count));
        output.push_str(&format!("  Warnings:        {}\n", report.summary.warning_count));
        output.push_str(&format!("  Error Rate:      {:.2}%\n", report.summary.error_rate));
        output.push_str(&format!("  Risk Score:      {:.1}/100\n", report.summary.risk_score));
        output.push_str(&format!("  Anomalies Found: {}\n\n", report.summary.anomaly_count));

        output.push_str(&format!("{}\n", "-".repeat(40)));
        output.push_str("  ERROR AGGREGATION\n");
        output.push_str(&format!("{}\n", "-".repeat(40)));
        output.push_str(&format!("  Total Errors: {}\n", report.error_aggregation.total_errors));
        output.push_str(&format!("  Fatal Errors: {}\n", report.error_aggregation.total_fatal));
        output.push_str(&format!("  Error Rate:   {:.2}%\n", report.error_aggregation.error_rate));

        output.push_str("\n  Top Error Messages:\n");
        for (i, (msg, count)) in report.error_aggregation.top_error_messages.iter().enumerate() {
            let display_msg = if msg.len() > 60 { &msg[..60] } else { msg };
            output.push_str(&format!("    {}. [{}x] {}\n", i + 1, count, display_msg));
        }

        if !report.error_aggregation.errors_by_source.is_empty() {
            output.push_str("\n  Errors by Source:\n");
            let mut sources: Vec<_> = report.error_aggregation.errors_by_source.iter().collect();
            sources.sort_by(|a, b| b.1.cmp(a.1));
            for (source, count) in sources {
                output.push_str(&format!("    {}: {}\n", source, count));
            }
        }

        output.push_str(&format!("\n{}\n", "-".repeat(40)));
        output.push_str("  ANOMALY DETECTION\n");
        output.push_str(&format!("{}\n", "-".repeat(40)));

        if report.anomaly_report.anomalies.is_empty() {
            output.push_str("  No anomalies detected.\n");
        } else {
            for (i, anomaly) in report.anomaly_report.anomalies.iter().enumerate() {
                output.push_str(&format!(
                    "\n  {}. [{:?}] {:?}\n",
                    i + 1,
                    anomaly.severity,
                    anomaly.anomaly_type
                ));
                output.push_str(&format!("     {}\n", anomaly.description));
                output.push_str(&format!("     Affected Entries: {}\n", anomaly.affected_entries));
            }
        }

        output.push_str(&format!("\n{}\n", "-".repeat(40)));
        output.push_str("  TOP ERROR ENTRIES\n");
        output.push_str(&format!("{}\n", "-".repeat(40)));

        for (i, entry) in report.top_entries.iter().enumerate() {
            let ts = entry.timestamp.as_deref().unwrap_or("N/A");
            let msg = if entry.message.len() > 80 { &entry.message[..80] } else { &entry.message };
            output.push_str(&format!(
                "  {}. [{}][{}] {} - {}\n",
                i + 1,
                ts,
                entry.level,
                entry.source,
                msg
            ));
        }

        output.push_str(&format!("\n{}\n", "=".repeat(60)));
        output.push_str(&format!("  Summary: {}\n", report.anomaly_report.summary));
        output.push_str(&format!("{}\n", "=".repeat(60)));

        output
    }

    fn format_markdown(report: &AnalysisReport) -> String {
        let mut md = String::new();

        md.push_str("# Log Analysis Report\n\n");
        md.push_str(&format!("**Generated:** {}\n\n", report.metadata.generated_at));
        md.push_str(&format!("**Tool:** {} v{}\n\n", report.metadata.tool, report.metadata.version));
        md.push_str(&format!("**Source Files:** `{}`\n\n", report.metadata.source_files.join("`, `")));

        md.push_str("## Summary\n\n");
        md.push_str("| Metric | Value |\n");
        md.push_str("|--------|-------|\n");
        md.push_str(&format!("| Total Lines | {} |\n", report.summary.total_lines));
        md.push_str(&format!("| Errors | {} |\n", report.summary.error_count));
        md.push_str(&format!("| Warnings | {} |\n", report.summary.warning_count));
        md.push_str(&format!("| Error Rate | {:.2}% |\n", report.summary.error_rate));
        md.push_str(&format!("| Risk Score | {:.1}/100 |\n", report.summary.risk_score));
        md.push_str(&format!("| Anomalies | {} |\n\n", report.summary.anomaly_count));

        md.push_str("## Error Aggregation\n\n");
        md.push_str(&format!("- **Total Errors:** {}\n", report.error_aggregation.total_errors));
        md.push_str(&format!("- **Fatal Errors:** {}\n", report.error_aggregation.total_fatal));
        md.push_str(&format!("- **Error Rate:** {:.2}%\n\n", report.error_aggregation.error_rate));

        if !report.error_aggregation.top_error_messages.is_empty() {
            md.push_str("### Top Error Messages\n\n");
            md.push_str("| # | Count | Message |\n");
            md.push_str("|---|-------|--------|\n");
            for (i, (msg, count)) in report.error_aggregation.top_error_messages.iter().enumerate() {
                let display_msg = if msg.len() > 80 { &msg[..80] } else { msg };
                md.push_str(&format!("| {} | {} | `{}` |\n", i + 1, count, display_msg.replace('|', "\\|")));
            }
            md.push('\n');
        }

        if !report.error_aggregation.errors_by_source.is_empty() {
            md.push_str("### Errors by Source\n\n");
            md.push_str("| Source | Count |\n");
            md.push_str("|--------|-------|\n");
            let mut sources: Vec<_> = report.error_aggregation.errors_by_source.iter().collect();
            sources.sort_by(|a, b| b.1.cmp(a.1));
            for (source, count) in sources {
                md.push_str(&format!("| {} | {} |\n", source, count));
            }
            md.push('\n');
        }

        md.push_str("## Anomaly Detection\n\n");
        if report.anomaly_report.anomalies.is_empty() {
            md.push_str("*No anomalies detected.*\n\n");
        } else {
            md.push_str("| # | Type | Severity | Description | Affected |\n");
            md.push_str("|---|------|----------|-------------|----------|\n");
            for (i, anomaly) in report.anomaly_report.anomalies.iter().enumerate() {
                let anomaly_type = format!("{:?}", anomaly.anomaly_type);
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    i + 1,
                    anomaly_type,
                    anomaly.severity,
                    anomaly.description.replace('|', "\\|"),
                    anomaly.affected_entries
                ));
            }
            md.push('\n');
        }

        if !report.top_entries.is_empty() {
            md.push_str("## Top Error Entries\n\n");
            for entry in &report.top_entries {
                let ts = entry.timestamp.as_deref().unwrap_or("N/A");
                let msg = if entry.message.len() > 100 { &entry.message[..100] } else { &entry.message };
                md.push_str(&format!("- **[{}] [{}] [{}]** {}\n", ts, entry.level, entry.source, msg));
            }
            md.push('\n');
        }

        md.push_str(&format!("---\n*{}\n", report.anomaly_report.summary));

        md
    }
}
