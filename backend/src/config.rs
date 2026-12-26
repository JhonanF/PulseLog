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
    pub bind_addr: String,
    pub max_body_bytes: usize,
    pub rate_limit_per_min: u32,
    pub export_dedup_cap: usize,
    pub admin_key: Option<String>,
    pub webhook_secret: String,
    pub retention_days: u32,
    pub retention_batch_size: usize,
    pub alert_eval_interval_sec: u64,
    pub allow_private_webhooks: bool,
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
            bind_addr: "127.0.0.1:8080".to_string(),
            max_body_bytes: 2 * 1024 * 1024,
            rate_limit_per_min: 600,
            export_dedup_cap: 250_000,
            admin_key: None,
            webhook_secret: "pulselog-change-me-webhook-secret".to_string(),
            retention_days: 14,
            retention_batch_size: 5_000,
            alert_eval_interval_sec: 15,
            allow_private_webhooks: false,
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
        if let Ok(val) = env::var("PULSELOG_BIND_ADDR") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.bind_addr = trimmed.to_string();
            }
        }
        if let Some(val) = parse_env_usize("PULSELOG_MAX_BODY_BYTES") {
            cfg.max_body_bytes = val.max(1024);
        }
        if let Some(val) = parse_env_u64("PULSELOG_RATE_LIMIT_PER_MIN") {
            cfg.rate_limit_per_min = u32::try_from(val).unwrap_or(u32::MAX).max(1);
        }
        if let Some(val) = parse_env_usize("PULSELOG_EXPORT_DEDUP_CAP") {
            cfg.export_dedup_cap = val.max(1_000);
        }
        if let Ok(val) = env::var("PULSELOG_ADMIN_KEY") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.admin_key = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = env::var("PULSELOG_WEBHOOK_SECRET") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.webhook_secret = trimmed.to_string();
            }
        }
        if let Some(val) = parse_env_u64("PULSELOG_RETENTION_DAYS") {
            cfg.retention_days = u32::try_from(val).unwrap_or(365).max(1);
        }
        if let Some(val) = parse_env_u64("PULSELOG_ALERT_INTERVAL_SEC") {
            cfg.alert_eval_interval_sec = val.max(5);
        }
        if let Ok(val) = env::var("PULSELOG_ALLOW_PRIVATE_WEBHOOKS") {
            cfg.allow_private_webhooks = matches!(val.trim(), "1" | "true" | "TRUE" | "yes");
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
