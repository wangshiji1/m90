use crate::models::{LogEntry, LogSource};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessProfile {
    pub total_requests: usize,
    pub unique_ips: usize,
    pub top_ips: Vec<IpProfile>,
    pub endpoint_distribution: Vec<EndpointProfile>,
    pub status_code_distribution: Vec<StatusCodeProfile>,
    pub response_time_stats: ResponseTimeStats,
    pub method_distribution: Vec<MethodProfile>,
    pub hourly_distribution: Vec<HourlyProfile>,
    pub top_user_agents: Vec<UserAgentProfile>,
    pub error_endpoints: Vec<EndpointProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpProfile {
    pub ip: String,
    pub request_count: usize,
    pub error_count: usize,
    pub error_rate: f64,
    pub avg_response_time: f64,
    pub top_endpoints: Vec<String>,
    pub status_codes: HashMap<u16, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProfile {
    pub endpoint: String,
    pub method: String,
    pub request_count: usize,
    pub error_count: usize,
    pub error_rate: f64,
    pub avg_response_time: f64,
    pub max_response_time: f64,
    pub p95_response_time: f64,
    pub status_codes: HashMap<u16, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusCodeProfile {
    pub code: u16,
    pub count: usize,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseTimeStats {
    pub avg_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub slow_count: usize,
    pub slow_threshold_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodProfile {
    pub method: String,
    pub count: usize,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyProfile {
    pub hour: String,
    pub request_count: usize,
    pub error_count: usize,
    pub avg_response_time_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAgentProfile {
    pub user_agent: String,
    pub count: usize,
    pub percentage: f64,
}

pub struct AccessProfiler {
    ip_data: HashMap<String, IpAccumulator>,
    endpoint_data: HashMap<String, EndpointAccumulator>,
    status_counts: HashMap<u16, usize>,
    method_counts: HashMap<String, usize>,
    hourly_data: HashMap<String, HourlyAccumulator>,
    ua_counts: HashMap<String, usize>,
    response_times: Vec<f64>,
    total_requests: usize,
    slow_threshold_ms: f64,
}

struct IpAccumulator {
    request_count: usize,
    error_count: usize,
    response_times: Vec<f64>,
    endpoints: HashMap<String, usize>,
    status_codes: HashMap<u16, usize>,
}

struct EndpointAccumulator {
    method: String,
    request_count: usize,
    error_count: usize,
    response_times: Vec<f64>,
    status_codes: HashMap<u16, usize>,
}

struct HourlyAccumulator {
    request_count: usize,
    error_count: usize,
    response_times: Vec<f64>,
}

impl AccessProfiler {
    pub fn new() -> Self {
        Self {
            ip_data: HashMap::new(),
            endpoint_data: HashMap::new(),
            status_counts: HashMap::new(),
            method_counts: HashMap::new(),
            hourly_data: HashMap::new(),
            ua_counts: HashMap::new(),
            response_times: Vec::new(),
            total_requests: 0,
            slow_threshold_ms: 5000.0,
        }
    }

    pub fn with_slow_threshold(mut self, ms: f64) -> Self {
        self.slow_threshold_ms = ms;
        self
    }

    pub fn consume(&mut self, entry: &LogEntry) {
        if !matches!(entry.source, LogSource::NginxAccess) {
            return;
        }

        self.total_requests += 1;

        let ip = entry.fields.get("remote_addr")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let uri = entry.fields.get("uri")
            .and_then(|v| v.as_str())
            .unwrap_or("/")
            .to_string();

        let method = entry.fields.get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_string();

        let status = entry.fields.get("status")
            .and_then(|v| v.as_u64())
            .unwrap_or(200) as u16;

        let response_time = entry.fields.get("request_time")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) * 1000.0;

        let ua = entry.fields.get("user_agent")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let hour_key = entry.timestamp.as_ref()
            .map(|ts| if ts.len() >= 13 { ts[..13].to_string() } else { ts.clone() })
            .unwrap_or_else(|| "unknown".to_string());

        let is_error = status >= 400;

        let ip_acc = self.ip_data.entry(ip.clone()).or_insert_with(|| IpAccumulator {
            request_count: 0,
            error_count: 0,
            response_times: Vec::new(),
            endpoints: HashMap::new(),
            status_codes: HashMap::new(),
        });
        ip_acc.request_count += 1;
        if is_error { ip_acc.error_count += 1; }
        ip_acc.response_times.push(response_time);
        *ip_acc.endpoints.entry(uri.clone()).or_insert(0) += 1;
        *ip_acc.status_codes.entry(status).or_insert(0) += 1;

        let endpoint_key = format!("{} {}", method, uri);
        let ep_acc = self.endpoint_data.entry(endpoint_key.clone()).or_insert_with(|| EndpointAccumulator {
            method: method.clone(),
            request_count: 0,
            error_count: 0,
            response_times: Vec::new(),
            status_codes: HashMap::new(),
        });
        ep_acc.request_count += 1;
        if is_error { ep_acc.error_count += 1; }
        ep_acc.response_times.push(response_time);
        *ep_acc.status_codes.entry(status).or_insert(0) += 1;

        *self.status_counts.entry(status).or_insert(0) += 1;
        *self.method_counts.entry(method).or_insert(0) += 1;
        self.response_times.push(response_time);

        let hour_acc = self.hourly_data.entry(hour_key).or_insert_with(|| HourlyAccumulator {
            request_count: 0,
            error_count: 0,
            response_times: Vec::new(),
        });
        hour_acc.request_count += 1;
        if is_error { hour_acc.error_count += 1; }
        hour_acc.response_times.push(response_time);

        *self.ua_counts.entry(ua).or_insert(0) += 1;
    }

    pub fn build_profile(&self) -> AccessProfile {
        let mut top_ips: Vec<IpProfile> = self.ip_data.iter()
            .map(|(ip, acc)| {
                let avg_rt = if acc.response_times.is_empty() { 0.0 } else { acc.response_times.iter().sum::<f64>() / acc.response_times.len() as f64 };
                let mut top_eps: Vec<(String, usize)> = acc.endpoints.iter().map(|(k, v)| (k.clone(), *v)).collect();
                top_eps.sort_by(|a, b| b.1.cmp(&a.1));
                IpProfile {
                    ip: ip.clone(),
                    request_count: acc.request_count,
                    error_count: acc.error_count,
                    error_rate: if acc.request_count > 0 { acc.error_count as f64 / acc.request_count as f64 * 100.0 } else { 0.0 },
                    avg_response_time: avg_rt,
                    top_endpoints: top_eps.iter().take(5).map(|(k, _)| k.clone()).collect(),
                    status_codes: acc.status_codes.clone(),
                }
            })
            .collect();
        top_ips.sort_by(|a, b| b.request_count.cmp(&a.request_count));
        top_ips.truncate(20);

        let mut endpoints: Vec<EndpointProfile> = self.endpoint_data.iter()
            .map(|(key, acc)| {
                let avg_rt = if acc.response_times.is_empty() { 0.0 } else { acc.response_times.iter().sum::<f64>() / acc.response_times.len() as f64 };
                let max_rt = acc.response_times.iter().cloned().fold(0.0f64, f64::max);
                let p95 = percentile(&acc.response_times, 95.0);
                EndpointProfile {
                    endpoint: key.clone(),
                    method: acc.method.clone(),
                    request_count: acc.request_count,
                    error_count: acc.error_count,
                    error_rate: if acc.request_count > 0 { acc.error_count as f64 / acc.request_count as f64 * 100.0 } else { 0.0 },
                    avg_response_time: avg_rt,
                    max_response_time: max_rt,
                    p95_response_time: p95,
                    status_codes: acc.status_codes.clone(),
                }
            })
            .collect();
        endpoints.sort_by(|a, b| b.request_count.cmp(&a.request_count));

        let mut error_endpoints: Vec<EndpointProfile> = endpoints.iter()
            .filter(|e| e.error_count > 0)
            .cloned()
            .collect();
        error_endpoints.sort_by(|a, b| b.error_count.cmp(&a.error_count));
        error_endpoints.truncate(10);

        let total_status: usize = self.status_counts.values().sum();
        let mut status_dist: Vec<StatusCodeProfile> = self.status_counts.iter()
            .map(|(code, count)| StatusCodeProfile {
                code: *code,
                count: *count,
                percentage: if total_status > 0 { *count as f64 / total_status as f64 * 100.0 } else { 0.0 },
            })
            .collect();
        status_dist.sort_by(|a, b| b.count.cmp(&a.count));

        let rt_stats = self.build_response_time_stats();

        let total_methods: usize = self.method_counts.values().sum();
        let mut method_dist: Vec<MethodProfile> = self.method_counts.iter()
            .map(|(method, count)| MethodProfile {
                method: method.clone(),
                count: *count,
                percentage: if total_methods > 0 { *count as f64 / total_methods as f64 * 100.0 } else { 0.0 },
            })
            .collect();
        method_dist.sort_by(|a, b| b.count.cmp(&a.count));

        let mut hourly: Vec<HourlyProfile> = self.hourly_data.iter()
            .map(|(hour, acc)| {
                let avg_rt = if acc.response_times.is_empty() { 0.0 } else { acc.response_times.iter().sum::<f64>() / acc.response_times.len() as f64 };
                HourlyProfile {
                    hour: hour.clone(),
                    request_count: acc.request_count,
                    error_count: acc.error_count,
                    avg_response_time_ms: avg_rt,
                }
            })
            .collect();
        hourly.sort_by(|a, b| a.hour.cmp(&b.hour));

        let total_ua: usize = self.ua_counts.values().sum();
        let mut top_uas: Vec<UserAgentProfile> = self.ua_counts.iter()
            .map(|(ua, count)| UserAgentProfile {
                user_agent: ua.clone(),
                count: *count,
                percentage: if total_ua > 0 { *count as f64 / total_ua as f64 * 100.0 } else { 0.0 },
            })
            .collect();
        top_uas.sort_by(|a, b| b.count.cmp(&a.count));
        top_uas.truncate(10);

        AccessProfile {
            total_requests: self.total_requests,
            unique_ips: self.ip_data.len(),
            top_ips,
            endpoint_distribution: endpoints,
            status_code_distribution: status_dist,
            response_time_stats: rt_stats,
            method_distribution: method_dist,
            hourly_distribution: hourly,
            top_user_agents: top_uas,
            error_endpoints,
        }
    }

    fn build_response_time_stats(&self) -> ResponseTimeStats {
        if self.response_times.is_empty() {
            return ResponseTimeStats {
                avg_ms: 0.0, min_ms: 0.0, max_ms: 0.0,
                p50_ms: 0.0, p90_ms: 0.0, p95_ms: 0.0, p99_ms: 0.0,
                slow_count: 0, slow_threshold_ms: self.slow_threshold_ms,
            };
        }

        let mut times = self.response_times.clone();
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let sum: f64 = times.iter().sum();
        let count = times.len();
        let slow_count = times.iter().filter(|&&t| t > self.slow_threshold_ms).count();

        ResponseTimeStats {
            avg_ms: sum / count as f64,
            min_ms: times[0],
            max_ms: times[count - 1],
            p50_ms: percentile_sorted(&times, 50.0),
            p90_ms: percentile_sorted(&times, 90.0),
            p95_ms: percentile_sorted(&times, 95.0),
            p99_ms: percentile_sorted(&times, 99.0),
            slow_count,
            slow_threshold_ms: self.slow_threshold_ms,
        }
    }

    pub fn format_profile_text(profile: &AccessProfile) -> String {
        let mut out = String::new();

        out.push_str(&format!("{}\n", "=".repeat(60)));
        out.push_str("  ACCESS PROFILE REPORT\n");
        out.push_str(&format!("{}\n\n", "=".repeat(60)));

        out.push_str(&format!("Total Requests: {}\n", profile.total_requests));
        out.push_str(&format!("Unique IPs:     {}\n\n", profile.unique_ips));

        out.push_str(&format!("{}\n", "-".repeat(40)));
        out.push_str("  TOP SOURCE IPS\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        for (i, ip) in profile.top_ips.iter().take(10).enumerate() {
            out.push_str(&format!(
                "  {}. {} - {} reqs, {:.1}% err, {:.1}ms avg\n",
                i + 1, ip.ip, ip.request_count, ip.error_rate, ip.avg_response_time
            ));
            if !ip.top_endpoints.is_empty() {
                out.push_str(&format!("     Top: {}\n", ip.top_endpoints[..3.min(ip.top_endpoints.len())].join(", ")));
            }
        }

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  ENDPOINT DISTRIBUTION\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        for (i, ep) in profile.endpoint_distribution.iter().take(15).enumerate() {
            let display = if ep.endpoint.len() > 50 { &ep.endpoint[..50] } else { &ep.endpoint };
            out.push_str(&format!(
                "  {}. [{}] {} - {} hits, {:.1}ms avg, {:.1}ms p95\n",
                i + 1, ep.method, display, ep.request_count, ep.avg_response_time, ep.p95_response_time
            ));
        }

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  ERROR ENDPOINTS\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        if profile.error_endpoints.is_empty() {
            out.push_str("  No error endpoints.\n");
        } else {
            for (i, ep) in profile.error_endpoints.iter().take(10).enumerate() {
                let display = if ep.endpoint.len() > 50 { &ep.endpoint[..50] } else { &ep.endpoint };
                out.push_str(&format!(
                    "  {}. {} - {} errors ({:.1}%), {} total\n",
                    i + 1, display, ep.error_count, ep.error_rate, ep.request_count
                ));
            }
        }

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  STATUS CODE DISTRIBUTION\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        for sc in &profile.status_code_distribution {
            let bar_len = (sc.percentage / 2.0) as usize;
            let bar: String = if sc.code >= 500 { "#".repeat(bar_len) } else if sc.code >= 400 { "x".repeat(bar_len) } else { "-".repeat(bar_len) };
            out.push_str(&format!("  {} - {:>5} ({:>5.1}%) {}\n", sc.code, sc.count, sc.percentage, bar));
        }

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  RESPONSE TIME STATS\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        let s = &profile.response_time_stats;
        out.push_str(&format!("  Avg:  {:.1}ms\n", s.avg_ms));
        out.push_str(&format!("  Min:  {:.1}ms\n", s.min_ms));
        out.push_str(&format!("  Max:  {:.1}ms\n", s.max_ms));
        out.push_str(&format!("  P50:  {:.1}ms\n", s.p50_ms));
        out.push_str(&format!("  P90:  {:.1}ms\n", s.p90_ms));
        out.push_str(&format!("  P95:  {:.1}ms\n", s.p95_ms));
        out.push_str(&format!("  P99:  {:.1}ms\n", s.p99_ms));
        out.push_str(&format!("  Slow (>{:.0}ms): {} requests\n", s.slow_threshold_ms, s.slow_count));

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  HTTP METHOD DISTRIBUTION\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        for m in &profile.method_distribution {
            out.push_str(&format!("  {} - {} ({:.1}%)\n", m.method, m.count, m.percentage));
        }

        out.push_str(&format!("\n{}\n", "-".repeat(40)));
        out.push_str("  TOP USER AGENTS\n");
        out.push_str(&format!("{}\n", "-".repeat(40)));
        for (i, ua) in profile.top_user_agents.iter().enumerate() {
            let display = if ua.user_agent.len() > 60 { &ua.user_agent[..60] } else { &ua.user_agent };
            out.push_str(&format!("  {}. {} ({} hits, {:.1}%)\n", i + 1, display, ua.count, ua.percentage));
        }

        out.push_str(&format!("\n{}\n", "=".repeat(60)));

        out
    }
}

fn percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty() { return 0.0; }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    percentile_sorted(&sorted, p)
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() { return 0.0; }
    let idx = (p / 100.0 * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
