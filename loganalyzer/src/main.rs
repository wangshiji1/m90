mod models;
mod parser;
mod filter;
mod analyzer;
mod source;
mod report;
mod streaming;
mod alert;
mod rules;
mod profile;

use clap::{Parser, Subcommand};
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};

use crate::analyzer::{AnomalyDetector};
use crate::filter::{FilterConfig, SearchEngine};
use crate::models::{LogLevel, LogSource};
use crate::parser::ParserRegistry;
use crate::report::{ReportFormat, ReportGenerator};
use crate::source::local::{DirectoryReader, read_local_file};
use crate::source::remote::{ChunkedDownloadConfig, RetryConfig, SshConfig, HttpConfig, fetch_remote_logs};
use crate::streaming::{StreamAccumulator, StreamingLogProcessor, generate_streaming_report};
use crate::alert::{AlertConfig, AlertEngine};
use crate::rules::RuleTemplate;
use crate::profile::AccessProfiler;

#[derive(Subcommand)]
enum RulesAction {
    #[command(about = "List available rule template presets")]
    List,

    #[command(about = "Export a rule template to file")]
    Export {
        #[arg(long, help = "Preset name: web-ops-default, database-ops-default, security-audit")]
        preset: String,

        #[arg(short, long, help = "Output file path")]
        output: String,
    },

    #[command(about = "Import a rule template from file")]
    Import {
        #[arg(short, long, help = "Input rule template file path")]
        input: String,

        #[arg(short, long, help = "Output file to save validated template")]
        output: Option<String>,
    },

    #[command(about = "Show details of a rule template")]
    Show {
        #[arg(long, help = "Preset name or file path")]
        source: String,
    },
}

#[derive(Parser)]
#[command(name = "loganalyzer")]
#[command(version = "0.1.0")]
#[command(about = "Cross-platform log analysis CLI tool")]
#[command(long_about = "A powerful log analysis tool supporting Nginx, App, and Database logs.\n\
    Features: multi-format parsing, keyword search, anomaly detection, error aggregation,\n\
    local/remote log fetching, and structured report generation.")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Analyze log files and generate a comprehensive report")]
    Analyze {
        #[arg(short, long, help = "Log file path(s) or directory")]
        input: Vec<String>,

        #[arg(short, long, help = "Log type hint: nginx-access, nginx-error, app, mysql, postgresql, auto")]
        log_type: Option<String>,

        #[arg(short, long, help = "Output report format: json, text, markdown")]
        format: Option<String>,

        #[arg(short, long, help = "Output file path (stdout if not specified)")]
        output: Option<String>,

        #[arg(long, help = "Minimum log level filter: trace, debug, info, warn, error, fatal")]
        level: Option<String>,

        #[arg(long, help = "Time range start (inclusive)")]
        time_start: Option<String>,

        #[arg(long, help = "Time range end (inclusive)")]
        time_end: Option<String>,

        #[arg(long, help = "Keyword filter (case-insensitive)")]
        keyword: Option<String>,

        #[arg(long, help = "Regex pattern filter")]
        regex: Option<String>,

        #[arg(long, help = "Error rate threshold for anomaly detection (default: 10.0)")]
        error_rate_threshold: Option<f64>,

        #[arg(long, help = "Spike detection factor (default: 3.0)")]
        spike_factor: Option<f64>,

        #[arg(long, default_value_t = 1000, help = "Streaming batch size (default: 1000). Lower = less memory, higher = faster")]
        batch_size: usize,

        #[arg(long, help = "Disable streaming, load entire file into memory (faster for small files)")]
        no_streaming: bool,

        #[arg(long, default_value_t = 200, help = "Maximum stack trace lines to aggregate (default: 200)")]
        max_stack_lines: usize,

        #[arg(long, help = "Disable multi-line stack trace aggregation")]
        no_multiline: bool,

        #[arg(long, help = "Alert rules config file (JSON)")]
        alert_config: Option<String>,

        #[arg(long, help = "Rule template file to apply")]
        rules_template: Option<String>,

        #[arg(long, help = "Include access profile in report")]
        profile: bool,
    },

    #[command(about = "Search for keywords or patterns in log files")]
    Search {
        #[arg(short, long, help = "Log file path(s)")]
        input: Vec<String>,

        #[arg(short, long, help = "Search query string")]
        query: String,

        #[arg(long, help = "Use regex search instead of plain text")]
        regex: bool,

        #[arg(long, help = "Case-sensitive search")]
        case_sensitive: bool,

        #[arg(short, long, help = "Search in specific field")]
        field: Option<String>,

        #[arg(long, help = "Maximum results to display")]
        limit: Option<usize>,

        #[arg(short, long, help = "Log type hint")]
        log_type: Option<String>,
    },

    #[command(about = "Fetch logs from remote servers via SSH or HTTP")]
    Fetch {
        #[arg(long, help = "Remote source type: ssh or http")]
        remote_type: String,

        #[arg(long, help = "SSH host")]
        host: Option<String>,

        #[arg(long, default_value = "22", help = "SSH port")]
        port: Option<u16>,

        #[arg(long, help = "SSH username")]
        username: Option<String>,

        #[arg(long, help = "SSH password")]
        password: Option<String>,

        #[arg(long, help = "SSH private key path")]
        key: Option<String>,

        #[arg(long, help = "Remote file path (SSH) or URL (HTTP)")]
        remote_path: Option<String>,

        #[arg(long, help = "HTTP headers (format: Key:Value)")]
        headers: Option<Vec<String>>,

        #[arg(long, help = "HTTP method")]
        method: Option<String>,

        #[arg(short, long, help = "Local output file path")]
        output: String,

        #[arg(long, default_value_t = 5, help = "Maximum retry attempts (default: 5)")]
        max_retries: u32,

        #[arg(long, default_value_t = 1000, help = "Initial retry delay in ms (default: 1000)")]
        initial_delay_ms: u64,

        #[arg(long, default_value_t = 30000, help = "Maximum retry delay in ms (default: 30000)")]
        max_delay_ms: u64,

        #[arg(long, default_value_t = 2.0, help = "Exponential backoff factor (default: 2.0)")]
        backoff_factor: f64,

        #[arg(long, default_value_t = 10, help = "Chunk size in MB for downloading (default: 10)")]
        chunk_size_mb: u64,

        #[arg(long, help = "Disable resume support for downloads")]
        no_resume: bool,
    },

    #[command(about = "Detect anomalies in log files")]
    Anomaly {
        #[arg(short, long, help = "Log file path(s)")]
        input: Vec<String>,

        #[arg(short, long, help = "Log type hint: nginx-access, nginx-error, app, mysql, postgresql, auto")]
        log_type: Option<String>,

        #[arg(short, long, help = "Output format: json, text, markdown")]
        format: Option<String>,

        #[arg(short, long, help = "Output file path")]
        output: Option<String>,

        #[arg(long, help = "Error rate threshold (default: 10.0)")]
        error_rate_threshold: Option<f64>,

        #[arg(long, help = "Spike detection factor (default: 3.0)")]
        spike_factor: Option<f64>,

        #[arg(long, help = "Slow response threshold in ms (default: 5000)")]
        slow_threshold: Option<f64>,

        #[arg(long, help = "Repeated error threshold (default: 10)")]
        repeat_threshold: Option<usize>,

        #[arg(long, default_value_t = 1000, help = "Streaming batch size (default: 1000)")]
        batch_size: usize,

        #[arg(long, help = "Disable streaming, load entire file into memory")]
        no_streaming: bool,

        #[arg(long, default_value_t = 200, help = "Maximum stack trace lines to aggregate (default: 200)")]
        max_stack_lines: usize,

        #[arg(long, help = "Disable multi-line stack trace aggregation")]
        no_multiline: bool,
    },

    #[command(about = "Generate access profile from Nginx logs")]
    Profile {
        #[arg(short, long, help = "Log file path(s)")]
        input: Vec<String>,

        #[arg(short, long, help = "Log type hint: nginx-access, app")]
        log_type: Option<String>,

        #[arg(short, long, help = "Output format: json, text")]
        format: Option<String>,

        #[arg(short, long, help = "Output file path")]
        output: Option<String>,

        #[arg(long, default_value_t = 5000.0, help = "Slow request threshold in ms (default: 5000)")]
        slow_threshold: f64,

        #[arg(long, default_value_t = 1000, help = "Streaming batch size")]
        batch_size: usize,

        #[arg(long, help = "Disable streaming mode")]
        no_streaming: bool,
    },

    #[command(about = "Manage analysis rule templates (import/export/list presets)")]
    Rules {
        #[command(subcommand)]
        rules_action: RulesAction,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Analyze {
            input,
            log_type,
            format,
            output,
            level,
            time_start,
            time_end,
            keyword,
            regex,
            error_rate_threshold,
            spike_factor,
            batch_size,
            no_streaming,
            max_stack_lines,
            no_multiline,
            alert_config,
            rules_template,
            profile,
        } => run_analyze(input, log_type, format, output, level, time_start, time_end, keyword, regex, error_rate_threshold, spike_factor, batch_size, no_streaming, max_stack_lines, no_multiline, alert_config, rules_template, profile),

        Commands::Search {
            input,
            query,
            regex,
            case_sensitive,
            field,
            limit,
            log_type,
        } => run_search(input, query, regex, case_sensitive, field, limit, log_type),

        Commands::Fetch {
            remote_type,
            host,
            port,
            username,
            password,
            key,
            remote_path,
            headers,
            method,
            output,
            max_retries,
            initial_delay_ms,
            max_delay_ms,
            backoff_factor,
            chunk_size_mb,
            no_resume,
        } => run_fetch(remote_type, host, port, username, password, key, remote_path, headers, method, output, max_retries, initial_delay_ms, max_delay_ms, backoff_factor, chunk_size_mb, no_resume),

        Commands::Anomaly {
            input,
            log_type,
            format,
            output,
            error_rate_threshold,
            spike_factor,
            slow_threshold,
            repeat_threshold,
            batch_size,
            no_streaming,
            max_stack_lines,
            no_multiline,
        } => run_anomaly(input, log_type, format, output, error_rate_threshold, spike_factor, slow_threshold, repeat_threshold, batch_size, no_streaming, max_stack_lines, no_multiline),

        Commands::Profile {
            input,
            log_type,
            format,
            output,
            slow_threshold,
            batch_size,
            no_streaming,
        } => run_profile(input, log_type, format, output, slow_threshold, batch_size, no_streaming),

        Commands::Rules {
            rules_action,
        } => run_rules(rules_action),
    }
}

fn resolve_source(log_type: &Option<String>) -> Option<LogSource> {
    log_type.as_ref().map(|t| match t.to_lowercase().as_str() {
        "nginx-access" | "nginx_access" => LogSource::NginxAccess,
        "nginx-error" | "nginx_error" => LogSource::NginxError,
        "app" | "application" => LogSource::AppService,
        "mysql" => LogSource::Mysql,
        "postgresql" | "postgres" | "pg" => LogSource::Postgresql,
        _ => LogSource::Generic,
    })
}

fn load_entries(paths: &[String], source_hint: Option<&LogSource>) -> anyhow::Result<(Vec<crate::models::LogEntry>, Vec<String>)> {
    let registry = ParserRegistry::new();
    let mut all_entries = Vec::new();
    let mut source_files = Vec::new();

    for path_str in paths {
        let path = std::path::Path::new(path_str);
        if path.is_dir() {
            let dir_reader = DirectoryReader::new(path_str, "*");
            let files = dir_reader.find_files()?;
            for file_reader in files {
                let file_path = file_reader.path().to_string_lossy().to_string();
                eprintln!("{} {}", "Reading".cyan().bold(), file_path);
                source_files.push(file_path.clone());

                let lines = read_local_file(&file_path)?;
                let detected_source = source_hint.cloned().or_else(|| {
                    let sample: Vec<&str> = lines.iter().take(20).map(|s| s.as_str()).collect();
                    registry.detect_parser(&sample).map(|p| p.source())
                });

                let pb = ProgressBar::new(lines.len() as u64);
                pb.set_style(ProgressStyle::default_bar()
                    .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} ({eta})")
                    .unwrap()
                    .progress_chars("#>-"));

                for line in &lines {
                    if let Some(entry) = registry.parse_line_auto(line, detected_source.as_ref()) {
                        all_entries.push(entry);
                    }
                    pb.inc(1);
                }
                pb.finish_and_clear();
            }
        } else {
            eprintln!("{} {}", "Reading".cyan().bold(), path_str);
            source_files.push(path_str.clone());

            let lines = read_local_file(path_str)?;
            let detected_source = source_hint.cloned().or_else(|| {
                let sample: Vec<&str> = lines.iter().take(20).map(|s| s.as_str()).collect();
                registry.detect_parser(&sample).map(|p| p.source())
            });

            let pb = ProgressBar::new(lines.len() as u64);
            pb.set_style(ProgressStyle::default_bar()
                .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} ({eta})")
                .unwrap()
                .progress_chars("#>-"));

            for line in &lines {
                if let Some(entry) = registry.parse_line_auto(line, detected_source.as_ref()) {
                    all_entries.push(entry);
                }
                pb.inc(1);
            }
            pb.finish_and_clear();
        }
    }

    eprintln!("{} {} entries parsed", "✓".green().bold(), all_entries.len());
    Ok((all_entries, source_files))
}

fn parse_level_filter(level_str: &Option<String>) -> Vec<LogLevel> {
    match level_str {
        Some(s) => {
            let level = LogLevel::from_str(s);
            vec![level]
        }
        None => Vec::new(),
    }
}

fn run_analyze(
    input: Vec<String>,
    log_type: Option<String>,
    format: Option<String>,
    output: Option<String>,
    level: Option<String>,
    time_start: Option<String>,
    time_end: Option<String>,
    keyword: Option<String>,
    regex: Option<String>,
    error_rate_threshold: Option<f64>,
    spike_factor: Option<f64>,
    batch_size: usize,
    no_streaming: bool,
    max_stack_lines: usize,
    no_multiline: bool,
    alert_config: Option<String>,
    rules_template: Option<String>,
    do_profile: bool,
) -> anyhow::Result<()> {
    if input.is_empty() {
        anyhow::bail!("No input files specified. Use --input to provide log file paths.");
    }

    let source_hint = resolve_source(&log_type);

    let level_filter = parse_level_filter(&level);
    let mut filter_config = FilterConfig::new();
    if !level_filter.is_empty() {
        filter_config = filter_config.with_level(level_filter);
    }
    if time_start.is_some() || time_end.is_some() {
        filter_config = filter_config.with_time_range(time_start, time_end);
    }
    if let Some(ref kw) = keyword {
        filter_config = filter_config.with_keyword(kw);
    }
    if let Some(ref re) = regex {
        filter_config = filter_config.with_regex(re);
    }

    let mut detector = AnomalyDetector::new();

    let mut alert_engine: Option<AlertEngine> = None;
    if let Some(ref alert_path) = alert_config {
        match AlertConfig::load_from_file(alert_path) {
            Ok(config) => {
                eprintln!("{} Alert rules loaded from {}", "ℹ".blue().bold(), alert_path);
                alert_engine = Some(AlertEngine::new(config));
            }
            Err(e) => eprintln!("{} Failed to load alert config: {}", "⚠".yellow(), e),
        }
    }
    if alert_engine.is_none() && alert_config.is_none() {
        let default_config = AlertConfig::with_default_rules();
        alert_engine = Some(AlertEngine::new(default_config));
    }

    if let Some(ref template_path) = rules_template {
        match RuleTemplate::import_from_file(template_path) {
            Ok(template) => {
                eprintln!("{} Rule template '{}' loaded from {}", "ℹ".blue().bold(), template.name, template_path);
                detector = template.build_anomaly_detector();
                if let Some(ref mut engine) = alert_engine {
                    let alert_config = template.build_alert_config();
                    *engine = AlertEngine::new(alert_config);
                }
            }
            Err(e) => eprintln!("{} Failed to load rule template: {}", "⚠".yellow(), e),
        }
    }

    if let Some(threshold) = error_rate_threshold {
        detector = detector.with_error_rate_threshold(threshold);
    }
    if let Some(factor) = spike_factor {
        detector = detector.with_spike_factor(factor);
    }

    let mut profiler = if do_profile { Some(AccessProfiler::new()) } else { None };

    let fmt = format
        .as_deref()
        .unwrap_or("text")
        .parse::<ReportFormat>()
        .unwrap_or(ReportFormat::Text);

    if no_streaming {
        eprintln!("{} Using in-memory mode (loads all data into memory)", "ℹ".blue().bold());
        let (entries, source_files) = load_entries(&input, source_hint.as_ref())?;

        let log_filter = crate::filter::LogFilter::new(filter_config)?;
        let filtered: Vec<_> = entries.into_iter().filter(|e| log_filter.matches(e)).collect();

        eprintln!("{} {} entries after filtering", "✓".green().bold(), filtered.len());

        if let Some(ref mut engine) = alert_engine {
            for entry in &filtered {
                engine.check_entry(entry);
            }
            let error_rate = if filtered.is_empty() { 0.0 } else { filtered.iter().filter(|e| e.level.is_error_or_above()).count() as f64 / filtered.len() as f64 * 100.0 };
            let error_count = filtered.iter().filter(|e| e.level.is_error_or_above()).count();
            engine.check_aggregate(error_rate, error_count, filtered.len());
            let alert_events = engine.take_events();
            if !alert_events.is_empty() {
                eprintln!("{} {} alert(s) triggered", "🚨".to_string(), alert_events.len());
            }
        }

        if let Some(ref mut p) = profiler {
            for entry in &filtered {
                p.consume(entry);
            }
        }

        let error_agg = crate::analyzer::ErrorAggregator::aggregate(&filtered);
        let anomaly_report = detector.detect(&filtered);
        let report = ReportGenerator::generate(&filtered, error_agg, anomaly_report, &source_files);

        let mut output_str = ReportGenerator::format_report(&report, fmt);

        if let Some(ref p) = profiler {
            let profile = p.build_profile();
            let profile_str = crate::profile::AccessProfiler::format_profile_text(&profile);
            output_str.push_str(&profile_str);
        }

        if let Some(ref path) = output {
            std::fs::write(path, &output_str)?;
            eprintln!("{} Report written to {}", "✓".green().bold(), path);
        } else {
            println!("{}", output_str);
        }
    } else {
        eprintln!("{} Using streaming mode (bounded memory) with batch size {}", "ℹ".blue().bold(), batch_size);

        let mut accumulator = StreamAccumulator::new(
            Some(filter_config),
            detector,
            source_hint.clone(),
        )?.with_buffer_size(batch_size);

        let processor = StreamingLogProcessor::new(source_hint.clone())
            .with_batch_size(batch_size)
            .with_max_stack_lines(max_stack_lines)
            .with_multiline(!no_multiline);

        let mut source_files = Vec::new();
        let mut total_processed = 0;

        for path_str in &input {
            let path = std::path::Path::new(path_str);
            if path.is_dir() {
                let dir_reader = DirectoryReader::new(path_str, "*");
                let files = dir_reader.find_files()?;
                for file_reader in files {
                    let file_path = file_reader.path().to_string_lossy().to_string();
                    eprintln!("{} {}", "Reading".cyan().bold(), file_path);
                    source_files.push(file_path.clone());

                    let processed = processor.process_file(&file_path, &mut accumulator, |_| {})?;
                    total_processed += processed;
                }
            } else {
                eprintln!("{} {}", "Reading".cyan().bold(), path_str);
                source_files.push(path_str.clone());
                let processed = processor.process_file(path_str, &mut accumulator, |_| {})?;
                total_processed += processed;
            }
        }

        eprintln!("{} {} entries parsed in streaming mode", "✓".green().bold(), total_processed);
        eprintln!("{} Peak memory usage: {} KB", "ℹ".blue().bold(), accumulator.stats().memory_peak_bytes / 1024);

        let (error_agg, anomaly_report, stats) = accumulator.finish();
        let sources = accumulator.sources();
        let top_entries = accumulator.top_entries().to_vec();

        if let Some(ref mut engine) = alert_engine {
            for entry in &top_entries {
                engine.check_entry(entry);
            }
            let error_rate = if stats.parsed_entries > 0 { stats.error_count as f64 / stats.parsed_entries as f64 * 100.0 } else { 0.0 };
            engine.check_aggregate(error_rate, stats.error_count, stats.parsed_entries);
            let alert_events = engine.take_events();
            if !alert_events.is_empty() {
                eprintln!("{} {} alert(s) triggered", "🚨".to_string(), alert_events.len());
            }
        }

        if profiler.is_some() {
            let registry = ParserRegistry::new();
            let profile_src = source_hint.clone().unwrap_or(LogSource::NginxAccess);
            for path_str in &input {
                let path = std::path::Path::new(path_str);
                let files: Vec<String> = if path.is_dir() {
                    let dir_reader = DirectoryReader::new(path_str, "*");
                    let found = dir_reader.find_files()?;
                    found.iter().map(|f| f.path().to_string_lossy().to_string()).collect()
                } else {
                    vec![path_str.clone()]
                };
                for file_path in &files {
                    if let Ok(file) = std::fs::File::open(file_path) {
                        let reader = std::io::BufReader::with_capacity(1024 * 1024, file);
                        use std::io::BufRead;
                        for line in reader.lines() {
                            if let Ok(line) = line {
                                let raw = line.trim_end_matches(|c| c == '\n' || c == '\r');
                                if let Some(entry) = registry.parse_line_auto(raw, Some(&profile_src)) {
                                    if let Some(ref mut p) = profiler {
                                        p.consume(&entry);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let report = generate_streaming_report(error_agg, anomaly_report, stats, sources, source_files, &top_entries);
        let mut output_str = ReportGenerator::format_report(&report, fmt);

        if let Some(ref p) = profiler {
            let profile = p.build_profile();
            let profile_str = crate::profile::AccessProfiler::format_profile_text(&profile);
            output_str.push_str(&profile_str);
        }

        if let Some(ref path) = output {
            std::fs::write(path, &output_str)?;
            eprintln!("{} Report written to {}", "✓".green().bold(), path);
        } else {
            println!("{}", output_str);
        }
    }

    Ok(())
}

fn run_search(
    input: Vec<String>,
    query: String,
    use_regex: bool,
    case_sensitive: bool,
    field: Option<String>,
    limit: Option<usize>,
    log_type: Option<String>,
) -> anyhow::Result<()> {
    if input.is_empty() {
        anyhow::bail!("No input files specified.");
    }

    let source_hint = resolve_source(&log_type);
    let (entries, _) = load_entries(&input, source_hint.as_ref())?;

    let results = if use_regex {
        SearchEngine::search_regex(&entries, &query)?
    } else if let Some(ref field_name) = field {
        SearchEngine::search_field(&entries, field_name, &query)
    } else {
        SearchEngine::search(&entries, &query, case_sensitive)
    };

    let limit = limit.unwrap_or(usize::MAX);
    let display_count = results.len().min(limit);

    eprintln!("{} {} matches found", "✓".green().bold(), results.len());

    for i in 0..display_count {
        let idx = results[i];
        let entry = &entries[idx];
        let ts = entry.timestamp.as_deref().unwrap_or("N/A");
        let level_str = format!("{:?}", entry.level);
        let level_colored = if entry.level.is_error_or_above() {
            level_str.red().bold()
        } else if matches!(entry.level, LogLevel::Warn) {
            level_str.yellow()
        } else {
            level_str.normal()
        };

        println!(
            "[{}] [{}] [{}] {}",
            ts.cyan(),
            level_colored,
            entry.source.to_string().blue(),
            entry.message
        );
    }

    if results.len() > display_count {
        eprintln!(
            "{} {} more results not shown (use --limit to increase)",
            "...".dimmed(),
            results.len() - display_count
        );
    }

    Ok(())
}

fn run_fetch(
    remote_type: String,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    key: Option<String>,
    remote_path: Option<String>,
    headers: Option<Vec<String>>,
    method: Option<String>,
    output: String,
    max_retries: u32,
    initial_delay_ms: u64,
    max_delay_ms: u64,
    backoff_factor: f64,
    chunk_size_mb: u64,
    no_resume: bool,
) -> anyhow::Result<()> {
    let retry_config = RetryConfig {
        max_retries,
        initial_delay_ms,
        max_delay_ms,
        backoff_factor,
        connect_timeout_secs: 30,
        read_timeout_secs: 120,
    };

    let chunked_config = ChunkedDownloadConfig {
        chunk_size_mb,
        enable_resume: !no_resume,
        enable_parallel: false,
        max_parallel_chunks: 1,
    };

    match remote_type.to_lowercase().as_str() {
        "ssh" => {
            let ssh_host = host.ok_or_else(|| anyhow::anyhow!("--host is required for SSH"))?;
            let ssh_user = username.ok_or_else(|| anyhow::anyhow!("--username is required for SSH"))?;
            let ssh_remote = remote_path.ok_or_else(|| anyhow::anyhow!("--remote-path is required for SSH"))?;

            if password.is_none() && key.is_none() {
                anyhow::bail!("Either --password or --key is required for SSH authentication");
            }

            let config = SshConfig {
                host: ssh_host,
                port: port.unwrap_or(22),
                username: ssh_user,
                password,
                private_key_path: key,
                remote_path: ssh_remote,
            };

            eprintln!("{} Fetching via SSH from {}:{}{}", "→".cyan().bold(), config.host, config.port, config.remote_path);
            eprintln!("{} Retry: max={}, backoff={}x, Chunk: {}MB, Resume: {}", "ℹ".blue().bold(), max_retries, backoff_factor, chunk_size_mb, if no_resume { "off" } else { "on" });
            let content = fetch_remote_logs(Some(config), None, &output, Some(retry_config), Some(chunked_config))?;
            eprintln!("{} Fetched {} bytes, saved to {}", "✓".green().bold(), content.len(), output);
        }
        "http" | "https" => {
            let url = remote_path.ok_or_else(|| anyhow::anyhow!("--remote-path (URL) is required for HTTP"))?;
            let parsed_headers = headers
                .unwrap_or_default()
                .iter()
                .filter_map(|h| {
                    let parts: Vec<&str> = h.splitn(2, ':').collect();
                    if parts.len() == 2 {
                        Some((parts[0].trim().to_string(), parts[1].trim().to_string()))
                    } else {
                        None
                    }
                })
                .collect();

            let config = HttpConfig {
                url,
                headers: parsed_headers,
                method: method.unwrap_or_else(|| "GET".to_string()),
            };

            eprintln!("{} Fetching via HTTP from {}", "→".cyan().bold(), config.url);
            eprintln!("{} Retry: max={}, backoff={}x, Chunk: {}MB, Resume: {}", "ℹ".blue().bold(), max_retries, backoff_factor, chunk_size_mb, if no_resume { "off" } else { "on" });
            let content = fetch_remote_logs(None, Some(config), &output, Some(retry_config), Some(chunked_config))?;
            eprintln!("{} Fetched {} bytes, saved to {}", "✓".green().bold(), content.len(), output);
        }
        _ => {
            anyhow::bail!("Unknown remote type: {}. Use 'ssh' or 'http'.", remote_type);
        }
    }

    Ok(())
}

fn run_anomaly(
    input: Vec<String>,
    log_type: Option<String>,
    format: Option<String>,
    output: Option<String>,
    error_rate_threshold: Option<f64>,
    spike_factor: Option<f64>,
    slow_threshold: Option<f64>,
    _repeat_threshold: Option<usize>,
    batch_size: usize,
    no_streaming: bool,
    max_stack_lines: usize,
    no_multiline: bool,
) -> anyhow::Result<()> {
    if input.is_empty() {
        anyhow::bail!("No input files specified.");
    }

    let source_hint = resolve_source(&log_type);

    let mut detector = AnomalyDetector::new();
    if let Some(threshold) = error_rate_threshold {
        detector = detector.with_error_rate_threshold(threshold);
    }
    if let Some(factor) = spike_factor {
        detector = detector.with_spike_factor(factor);
    }
    if let Some(ms) = slow_threshold {
        detector = detector.with_slow_threshold(ms);
    }

    let fmt = format
        .as_deref()
        .unwrap_or("text")
        .parse::<ReportFormat>()
        .unwrap_or(ReportFormat::Text);

    if no_streaming {
        let (entries, source_files) = load_entries(&input, source_hint.as_ref())?;
        let anomaly_report = detector.detect(&entries);
        let error_agg = crate::analyzer::ErrorAggregator::aggregate(&entries);
        let report = ReportGenerator::generate(&entries, error_agg, anomaly_report, &source_files);

        let output_str = ReportGenerator::format_report(&report, fmt);
        if let Some(ref path) = output {
            std::fs::write(path, &output_str)?;
            eprintln!("{} Anomaly report written to {}", "✓".green().bold(), path);
        } else {
            println!("{}", output_str);
        }
    } else {
        eprintln!("{} Using streaming anomaly detection with batch size {}", "ℹ".blue().bold(), batch_size);

        let mut accumulator = StreamAccumulator::new(
            None,
            detector,
            source_hint.clone(),
        )?.with_buffer_size(batch_size);

        let processor = StreamingLogProcessor::new(source_hint)
            .with_batch_size(batch_size)
            .with_max_stack_lines(max_stack_lines)
            .with_multiline(!no_multiline);

        let mut source_files = Vec::new();
        let mut total_processed = 0;

        for path_str in &input {
            let path = std::path::Path::new(path_str);
            if path.is_dir() {
                let dir_reader = DirectoryReader::new(path_str, "*");
                let files = dir_reader.find_files()?;
                for file_reader in files {
                    let file_path = file_reader.path().to_string_lossy().to_string();
                    eprintln!("{} {}", "Reading".cyan().bold(), file_path);
                    source_files.push(file_path.clone());
                    let processed = processor.process_file(&file_path, &mut accumulator, |_| {})?;
                    total_processed += processed;
                }
            } else {
                eprintln!("{} {}", "Reading".cyan().bold(), path_str);
                source_files.push(path_str.clone());
                let processed = processor.process_file(path_str, &mut accumulator, |_| {})?;
                total_processed += processed;
            }
        }

        eprintln!("{} {} entries processed", "✓".green().bold(), total_processed);
        eprintln!("{} Peak memory usage: {} KB", "ℹ".blue().bold(), accumulator.stats().memory_peak_bytes / 1024);

        let (error_agg, anomaly_report, stats) = accumulator.finish();
        let sources = accumulator.sources();
        let top_entries = accumulator.top_entries().to_vec();

        let report = generate_streaming_report(error_agg, anomaly_report, stats, sources, source_files, &top_entries);
        let output_str = ReportGenerator::format_report(&report, fmt);

        if let Some(ref path) = output {
            std::fs::write(path, &output_str)?;
            eprintln!("{} Anomaly report written to {}", "✓".green().bold(), path);
        } else {
            println!("{}", output_str);
        }
    }

    Ok(())
}

fn run_profile(
    input: Vec<String>,
    log_type: Option<String>,
    format: Option<String>,
    output: Option<String>,
    slow_threshold: f64,
    _batch_size: usize,
    no_streaming: bool,
) -> anyhow::Result<()> {
    if input.is_empty() {
        anyhow::bail!("No input files specified. Use --input to provide log file paths.");
    }

    let source_hint = resolve_source(&log_type);
    let fmt_str = format.as_deref().unwrap_or("text");

    let mut profiler = AccessProfiler::new().with_slow_threshold(slow_threshold);

    if no_streaming {
        let (entries, _) = load_entries(&input, source_hint.as_ref())?;
        for entry in &entries {
            profiler.consume(entry);
        }
    } else {
        let registry = ParserRegistry::new();

        for path_str in &input {
            let path = std::path::Path::new(path_str);
            let files: Vec<String> = if path.is_dir() {
                let dir_reader = DirectoryReader::new(path_str, "*");
                let found = dir_reader.find_files()?;
                found.iter().map(|f| f.path().to_string_lossy().to_string()).collect()
            } else {
                vec![path_str.clone()]
            };

            for file_path in &files {
                eprintln!("{} {}", "Reading".cyan().bold(), file_path);
                let file = std::fs::File::open(file_path)?;
                let reader = std::io::BufReader::with_capacity(1024 * 1024, file);

                use std::io::BufRead;
                for line in reader.lines() {
                    let line = line?;
                    let raw_line = line.trim_end_matches(|c| c == '\n' || c == '\r');
                    if let Some(entry) = registry.parse_line_auto(raw_line, source_hint.as_ref()) {
                        profiler.consume(&entry);
                    }
                }
            }
        }

        eprintln!("{} Profiling complete", "✓".green().bold());
    }

    let profile = profiler.build_profile();

    let output_str = match fmt_str {
        "json" => serde_json::to_string_pretty(&profile)?,
        _ => crate::profile::AccessProfiler::format_profile_text(&profile),
    };

    if let Some(ref path) = output {
        std::fs::write(path, &output_str)?;
        eprintln!("{} Profile written to {}", "✓".green().bold(), path);
    } else {
        println!("{}", output_str);
    }

    Ok(())
}

fn run_rules(action: RulesAction) -> anyhow::Result<()> {
    match action {
        RulesAction::List => {
            println!("{}\n", "Available Rule Template Presets:".bold());
            println!("{:<25} {}", "NAME", "DESCRIPTION");
            println!("{}", "-".repeat(60));
            for (name, desc) in RuleTemplate::list_presets() {
                println!("{:<25} {}", name, desc);
            }
            println!("\nUse 'loganalyzer rules export --preset <name> -o <file>' to export a template.");
        }
        RulesAction::Export { preset, output } => {
            let template = RuleTemplate::get_preset(&preset)
                .ok_or_else(|| anyhow::anyhow!("Unknown preset: {}. Available: web-ops-default, database-ops-default, security-audit", preset))?;

            template.export_to_file(&output)?;
            eprintln!("{} Rule template '{}' exported to {}", "✓".green().bold(), preset, output);
        }
        RulesAction::Import { input, output } => {
            let template = RuleTemplate::import_from_file(&input)?;
            eprintln!("{} Rule template '{}' (v{}) imported successfully", "✓".green().bold(), template.name, template.version);
            eprintln!("  Description: {}", template.description);
            eprintln!("  Anomaly rules: error_rate_threshold={}, spike_factor={}, slow_threshold={}ms",
                template.anomaly_rules.error_rate_threshold,
                template.anomaly_rules.spike_factor,
                template.anomaly_rules.slow_threshold_ms);
            eprintln!("  Alert rules: {} rules configured", template.alert_rules.rules.len());

            if let Some(ref out_path) = output {
                template.export_to_file(out_path)?;
                eprintln!("{} Validated template saved to {}", "✓".green().bold(), out_path);
            }
        }
        RulesAction::Show { source } => {
            let template = if std::path::Path::new(&source).exists() {
                RuleTemplate::import_from_file(&source)?
            } else {
                RuleTemplate::get_preset(&source)
                    .ok_or_else(|| anyhow::anyhow!("Unknown preset or file: {}", source))?
            };

            println!("{}", serde_json::to_string_pretty(&template)?);
        }
    }

    Ok(())
}
