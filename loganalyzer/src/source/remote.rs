use std::fs::{File, OpenOptions};
use std::io::{Read, Write, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};

#[derive(Debug, Clone)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub remote_path: String,
}

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub method: String,
}

#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub backoff_factor: f64,
    pub connect_timeout_secs: u64,
    pub read_timeout_secs: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 5,
            initial_delay_ms: 1000,
            max_delay_ms: 30000,
            backoff_factor: 2.0,
            connect_timeout_secs: 30,
            read_timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChunkedDownloadConfig {
    pub chunk_size_mb: u64,
    pub enable_resume: bool,
    pub enable_parallel: bool,
    pub max_parallel_chunks: u32,
}

impl Default for ChunkedDownloadConfig {
    fn default() -> Self {
        Self {
            chunk_size_mb: 10,
            enable_resume: true,
            enable_parallel: false,
            max_parallel_chunks: 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub retries_used: u32,
}

fn retry_with_backoff<F, T>(config: &RetryConfig, mut operation: F) -> anyhow::Result<T>
where
    F: FnMut(u32) -> anyhow::Result<T>,
{
    let mut last_error = None;
    let mut delay = config.initial_delay_ms;

    for attempt in 0..=config.max_retries {
        match operation(attempt) {
            Ok(result) => return Ok(result),
            Err(e) => {
                last_error = Some(e);
                if attempt == config.max_retries {
                    break;
                }

                delay = (delay as f64 * config.backoff_factor).min(config.max_delay_ms as f64) as u64;
                thread::sleep(Duration::from_millis(delay));
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded")))
}

fn get_remote_file_size_ssh(config: &SshConfig) -> anyhow::Result<u64> {
    let mut ssh_cmd = Command::new("ssh");
    ssh_cmd.arg("-p").arg(config.port.to_string());
    if let Some(ref key_path) = config.private_key_path {
        ssh_cmd.arg("-i").arg(key_path);
    }
    ssh_cmd.arg("-o").arg("StrictHostKeyChecking=no");
    ssh_cmd.arg("-o").arg("ConnectTimeout=10");
    ssh_cmd.arg(format!("{}@{}", config.username, config.host));
    ssh_cmd.arg("stat");
    ssh_cmd.arg("-c");
    ssh_cmd.arg("%s");
    ssh_cmd.arg(&config.remote_path);

    let output = ssh_cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("Failed to get remote file size: {}", stderr);
    }

    let size_str = String::from_utf8_lossy(&output.stdout);
    let size: u64 = size_str.trim().parse()?;
    Ok(size)
}

fn get_remote_file_size_http(config: &HttpConfig) -> anyhow::Result<u64> {
    let agent = ureq::Agent::new_with_defaults();

    let mut req = agent.head(&config.url);
    for (key, value) in &config.headers {
        req = req.header(key, value);
    }

    let response = req.call()?;
    let content_length = response.headers().get("Content-Length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let accepts_ranges = response.headers().get("Accept-Ranges")
        .map(|v| v.to_str().unwrap_or("") == "bytes")
        .unwrap_or(false);

    if !accepts_ranges {
        eprintln!("{} Server does not support range requests, resume may not work", "⚠".yellow());
    }

    Ok(content_length)
}

pub struct SshLogReader {
    config: SshConfig,
    retry_config: RetryConfig,
    chunk_config: ChunkedDownloadConfig,
}

impl SshLogReader {
    pub fn new(config: SshConfig) -> Self {
        Self {
            config,
            retry_config: RetryConfig::default(),
            chunk_config: ChunkedDownloadConfig::default(),
        }
    }

    pub fn with_retry_config(mut self, retry: RetryConfig) -> Self {
        self.retry_config = retry;
        self
    }

    pub fn with_chunk_config(mut self, chunk: ChunkedDownloadConfig) -> Self {
        self.chunk_config = chunk;
        self
    }

    pub fn fetch_to_local_with_progress<F>(
        &self,
        local_path: &str,
        mut progress_cb: F,
    ) -> anyhow::Result<String>
    where
        F: FnMut(DownloadProgress),
    {
        let remote_size = retry_with_backoff(&self.retry_config, |attempt| {
            eprintln!("{} Getting remote file size (attempt {})", "→".cyan(), attempt + 1);
            get_remote_file_size_ssh(&self.config)
        })?;

        let mut downloaded = if self.chunk_config.enable_resume {
            let path = Path::new(local_path);
            if path.exists() {
                path.metadata()?.len()
            } else {
                0
            }
        } else {
            0
        };

        if downloaded > 0 && downloaded >= remote_size {
            eprintln!("{} File already complete, skipping download", "✓".green());
            return Ok(std::fs::read_to_string(local_path)?);
        }

        let pb = ProgressBar::new(remote_size);
        pb.set_position(downloaded);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}",
            )
            .unwrap()
            .progress_chars("#>-"),
        );

        if downloaded > 0 {
            eprintln!("{} Resuming download from {} bytes", "↻".yellow(), downloaded);
        }

        let mut retries = 0;

        retry_with_backoff(&self.retry_config, |attempt| {
            retries = attempt;
            let remote_spec = format!(
                "{}@{}:{}",
                self.config.username, self.config.host, self.config.remote_path
            );

            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(local_path)?;

            if downloaded == 0 {
                let mut scp_cmd = Command::new("scp");
                scp_cmd.arg("-P").arg(self.config.port.to_string());
                if let Some(ref key_path) = self.config.private_key_path {
                    scp_cmd.arg("-i").arg(key_path);
                }
                scp_cmd.arg("-o").arg("StrictHostKeyChecking=no");
                scp_cmd.arg("-o").arg(format!("ConnectTimeout={}", self.retry_config.connect_timeout_secs));
                scp_cmd.arg(&remote_spec);
                scp_cmd.arg(local_path);

                let output = scp_cmd.output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(anyhow::anyhow!("scp command failed: {}", stderr));
                }

                downloaded = remote_size;
                pb.set_position(downloaded);
            } else {
                let mut ssh_cmd = Command::new("ssh");
                ssh_cmd.arg("-p").arg(self.config.port.to_string());
                if let Some(ref key_path) = self.config.private_key_path {
                    ssh_cmd.arg("-i").arg(key_path);
                }
                ssh_cmd.arg("-o").arg("StrictHostKeyChecking=no");
                ssh_cmd.arg("-o").arg(format!("ConnectTimeout={}", self.retry_config.connect_timeout_secs));
                ssh_cmd.arg(format!("{}@{}", self.config.username, self.config.host));
                ssh_cmd.arg("tail");
                ssh_cmd.arg("-c");
                ssh_cmd.arg(format!("+{}", downloaded + 1));
                ssh_cmd.arg(&self.config.remote_path);

                let mut child = ssh_cmd
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?;

                let mut stdout = child.stdout.take().unwrap();
                let mut buffer = vec![0u8; 64 * 1024];
                let start_time = std::time::Instant::now();

                loop {
                    let bytes_read = stdout.read(&mut buffer)?;
                    if bytes_read == 0 {
                        break;
                    }
                    file.write_all(&buffer[..bytes_read])?;
                    downloaded += bytes_read as u64;
                    pb.set_position(downloaded);

                    let elapsed = start_time.elapsed().as_secs_f64();
                    let speed = if elapsed > 0.0 {
                        downloaded as f64 / elapsed
                    } else {
                        0.0
                    };

                    progress_cb(DownloadProgress {
                        bytes_downloaded: downloaded,
                        total_bytes: remote_size,
                        speed_bps: speed,
                        retries_used: retries,
                    });
                }

                let status = child.wait()?;
                if !status.success() {
                    let stderr = child.stderr.as_mut()
                        .and_then(|s| {
                            let mut buf = String::new();
                            s.read_to_string(&mut buf).ok().map(|_| buf)
                        })
                        .unwrap_or_default();
                    return Err(anyhow::anyhow!("SSH tail command failed: {}", stderr));
                }
            }

            pb.finish_and_clear();
            Ok(())
        })?;

        let content = std::fs::read_to_string(local_path)?;
        Ok(content)
    }

    pub fn fetch_to_local(&self, local_path: &str) -> anyhow::Result<String> {
        self.fetch_to_local_with_progress(local_path, |_| {})
    }
}

pub struct HttpLogReader {
    config: HttpConfig,
    retry_config: RetryConfig,
    chunk_config: ChunkedDownloadConfig,
}

impl HttpLogReader {
    pub fn new(config: HttpConfig) -> Self {
        Self {
            config,
            retry_config: RetryConfig::default(),
            chunk_config: ChunkedDownloadConfig::default(),
        }
    }

    pub fn with_retry_config(mut self, retry: RetryConfig) -> Self {
        self.retry_config = retry;
        self
    }

    pub fn with_chunk_config(mut self, chunk: ChunkedDownloadConfig) -> Self {
        self.chunk_config = chunk;
        self
    }

    pub fn fetch_chunked_with_progress<F>(
        &self,
        local_path: &str,
        mut progress_cb: F,
    ) -> anyhow::Result<String>
    where
        F: FnMut(DownloadProgress),
    {
        let total_size = get_remote_file_size_http(&self.config)?;

        let mut downloaded = if self.chunk_config.enable_resume {
            let path = Path::new(local_path);
            if path.exists() {
                path.metadata()?.len()
            } else {
                0
            }
        } else {
            0
        };

        if total_size > 0 && downloaded >= total_size {
            eprintln!("{} File already complete, skipping download", "✓".green());
            return Ok(std::fs::read_to_string(local_path)?);
        }

        let pb = ProgressBar::new(total_size.max(1));
        pb.set_position(downloaded);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}",
            )
            .unwrap()
            .progress_chars("#>-"),
        );

        let chunk_size = self.chunk_config.chunk_size_mb * 1024 * 1024;
        let mut retries = 0;

        while total_size == 0 || downloaded < total_size {
            let end = if total_size > 0 {
                (downloaded + chunk_size - 1).min(total_size - 1)
            } else {
                downloaded + chunk_size - 1
            };

            let result = retry_with_backoff(&self.retry_config, |attempt| {
                retries = attempt;
                let agent = ureq::Agent::new_with_defaults();

                let mut req = agent.get(&self.config.url);
                for (key, value) in &self.config.headers {
                    req = req.header(key, value);
                }

                if self.chunk_config.enable_resume && downloaded > 0 {
                    req = req.header("Range", format!("bytes={}-{}", downloaded, end));
                }

                let response = req.call()?;

                if response.status() == 206 {
                    eprintln!("{} Partial content received (resuming)", "↻".yellow());
                }

                let mut file = if downloaded == 0 {
                    File::create(local_path)?
                } else {
                    let mut f = OpenOptions::new()
                        .write(true)
                        .open(local_path)?;
                    f.seek(SeekFrom::Start(downloaded))?;
                    f
                };

                let body = response.into_body();
                let mut body_reader = body.into_reader();
                let mut buffer = vec![0u8; 64 * 1024];
                let start_time = std::time::Instant::now();

                loop {
                    let bytes_read = body_reader.read(&mut buffer)?;
                    if bytes_read == 0 {
                        break;
                    }
                    file.write_all(&buffer[..bytes_read])?;
                    downloaded += bytes_read as u64;
                    pb.set_position(downloaded);

                    let elapsed = start_time.elapsed().as_secs_f64();
                    let speed = if elapsed > 0.0 {
                        downloaded as f64 / elapsed
                    } else {
                        0.0
                    };

                    progress_cb(DownloadProgress {
                        bytes_downloaded: downloaded,
                        total_bytes: total_size,
                        speed_bps: speed,
                        retries_used: retries,
                    });
                }

                Ok::<(), anyhow::Error>(())
            });

            if let Err(e) = result {
                pb.finish_and_clear();
                return Err(e);
            }

            if total_size == 0 {
                break;
            }
        }

        pb.finish_and_clear();

        if self.chunk_config.enable_resume && downloaded > 0 {
            eprintln!("{} Download completed: {} bytes (resumed from {} bytes)", "✓".green(), downloaded, 0u64);
        }

        let content = std::fs::read_to_string(local_path)?;
        Ok(content)
    }

    pub fn fetch(&self) -> anyhow::Result<String> {
        retry_with_backoff(&self.retry_config, |attempt| {
            if attempt > 0 {
                eprintln!("{} Retrying fetch (attempt {})", "↻".yellow(), attempt + 1);
            }

            let agent = ureq::Agent::new_with_defaults();
            let mut req = agent.get(&self.config.url);
            for (key, value) in &self.config.headers {
                req = req.header(key, value);
            }

            let response = req.call()?;
            let body = response.into_body().read_to_string()?;
            Ok(body)
        })
    }

    pub fn fetch_to_local(&self, local_path: &str) -> anyhow::Result<String> {
        self.fetch_chunked_with_progress(local_path, |_| {})
    }
}

pub fn fetch_remote_logs(
    ssh_config: Option<SshConfig>,
    http_config: Option<HttpConfig>,
    local_cache: &str,
    retry_config: Option<RetryConfig>,
    chunked_config: Option<ChunkedDownloadConfig>,
) -> anyhow::Result<String> {
    if let Some(config) = ssh_config {
        let mut reader = SshLogReader::new(config);
        if let Some(r) = retry_config {
            reader = reader.with_retry_config(r);
        }
        if let Some(c) = chunked_config {
            reader = reader.with_chunk_config(c);
        }
        return reader.fetch_to_local(local_cache);
    }

    if let Some(config) = http_config {
        let mut reader = HttpLogReader::new(config);
        if let Some(r) = retry_config {
            reader = reader.with_retry_config(r);
        }
        if let Some(c) = chunked_config {
            reader = reader.with_chunk_config(c);
        }
        return reader.fetch_to_local(local_cache);
    }

    anyhow::bail!("No remote configuration provided");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exponential_backoff_calculation() {
        let config = RetryConfig {
            max_retries: 3,
            initial_delay_ms: 1000,
            max_delay_ms: 30000,
            backoff_factor: 2.0,
            connect_timeout_secs: 30,
            read_timeout_secs: 120,
        };

        let mut delay = config.initial_delay_ms;
        delay = (delay as f64 * config.backoff_factor).min(config.max_delay_ms as f64) as u64;
        assert_eq!(delay, 2000);

        delay = (delay as f64 * config.backoff_factor).min(config.max_delay_ms as f64) as u64;
        assert_eq!(delay, 4000);

        delay = (delay as f64 * config.backoff_factor).min(config.max_delay_ms as f64) as u64;
        assert_eq!(delay, 8000);
    }

    #[test]
    fn test_retry_with_backoff_success_first_attempt() {
        let config = RetryConfig::default();
        let result = retry_with_backoff(&config, |_| Ok(42));
        assert_eq!(result.unwrap(), 42);
    }

    #[test]
    fn test_retry_with_backoff_success_after_retries() {
        let config = RetryConfig::default();
        let mut attempts = 0;
        let result = retry_with_backoff(&config, |attempt| {
            attempts += 1;
            if attempt < 2 {
                Err(anyhow::anyhow!("fail"))
            } else {
                Ok(attempts)
            }
        });
        assert_eq!(result.unwrap(), 3);
    }
}
