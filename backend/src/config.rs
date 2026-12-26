use std::env;
use std::path::PathBuf;

use chrono::Utc;

pub const DEFAULT_NOISE_PATHS: &[&str] = &[
    "/health",
    "/healthz",
    "/ready",
    "/livez",
    "/metrics",
    "/favicon.ico",
];

#[derive(Debug, Clone)]
pub struct PulseConfig {
    pub data_dir: PathBuf,
    pub batch_size: usize,
    pub flush_interval_ms: u64,
    pub channel_capacity: usize,
    pub writer_cache_kb: i64,
    pub reader_cache_kb: i64,
    pub query_timeout_ms: u64,
    pub noise_paths: Vec<String>,
    pub ip_salt: String,
}

impl Default for PulseConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            batch_size: 500,
            flush_interval_ms: 100,
            channel_capacity: 2048,
            writer_cache_kb: 4000,
            reader_cache_kb: 2000,
            query_timeout_ms: 2500,
            noise_paths: DEFAULT_NOISE_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            ip_salt: default_daily_salt(),
        }
    }
}

impl PulseConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();

        if let Ok(val) = env::var("PULSELOG_DATA_DIR") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.data_dir = PathBuf::from(trimmed);
            }
        }
        if let Some(val) = parse_env_usize("PULSELOG_BATCH_SIZE") {
            cfg.batch_size = val.max(1);
        }
        if let Some(val) = parse_env_u64("PULSELOG_FLUSH_INTERVAL_MS") {
            cfg.flush_interval_ms = val.max(10);
        }
        if let Some(val) = parse_env_usize("PULSELOG_CHANNEL_CAPACITY") {
            cfg.channel_capacity = val.max(16);
        }
        if let Some(val) = parse_env_i64("PULSELOG_WRITER_CACHE_KB") {
            cfg.writer_cache_kb = val.max(512);
        }
        if let Some(val) = parse_env_i64("PULSELOG_READER_CACHE_KB") {
            cfg.reader_cache_kb = val.max(512);
        }
        if let Some(val) = parse_env_u64("PULSELOG_QUERY_TIMEOUT_MS") {
            cfg.query_timeout_ms = val.max(100);
        }
        if let Ok(val) = env::var("PULSELOG_NOISE_PATHS") {
            let parsed: Vec<String> = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !parsed.is_empty() {
                cfg.noise_paths = parsed;
            }
        }
        if let Ok(val) = env::var("PULSELOG_IP_SALT") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.ip_salt = trimmed.to_string();
            }
        }

        cfg
    }
}

fn default_daily_salt() -> String {
    let day = Utc::now().format("%Y-%m-%d").to_string();
    format!("pulselog-daily-salt-{day}")
}

fn parse_env_usize(key: &str) -> Option<usize> {
    env::var(key).ok()?.trim().parse::<usize>().ok()
}

fn parse_env_u64(key: &str) -> Option<u64> {
    env::var(key).ok()?.trim().parse::<u64>().ok()
}

fn parse_env_i64(key: &str) -> Option<i64> {
    env::var(key).ok()?.trim().parse::<i64>().ok()
}
