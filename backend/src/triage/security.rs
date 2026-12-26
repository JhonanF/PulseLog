use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

use regex::Regex;

use crate::model::{ParsedEvent, SecurityFinding, Severity};

pub const MAX_TRACKED_IPS: usize = 10_000;
const WINDOW_MS: i64 = 60_000;
const BRUTE_FORCE_THRESHOLD: u32 = 20;
const RATE_ABUSE_THRESHOLD: u32 = 30;

struct IpWindow {
    window_start_ms: i64,
    auth_fail_count: u32,
    rate_limit_count: u32,
    last_alert_auth_ms: i64,
    last_alert_rate_ms: i64,
}

pub struct SecurityDetector {
    ip_windows: HashMap<Arc<str>, IpWindow>,
    ip_order: VecDeque<Arc<str>>,
}

impl Default for SecurityDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityDetector {
    pub fn new() -> Self {
        Self {
            ip_windows: HashMap::new(),
            ip_order: VecDeque::new(),
        }
    }

    pub fn tracked_ip_count(&self) -> usize {
        self.ip_windows.len()
    }

    pub fn inspect(&mut self, event: &ParsedEvent) -> Option<SecurityFinding> {
        let ip_hash = event.ip_hash.as_deref().unwrap_or("unknown");

        // 1. Signature-based checks on path and message
        let target_path = event.path.as_deref().unwrap_or("");
        if let Some((attack_type, severity)) = match_signatures(target_path, &event.message) {
            return Some(SecurityFinding {
                ts_ms: event.ts_ms,
                service: event.service.clone(),
                attack_type: attack_type.to_string(),
                severity,
                ip_hash: ip_hash.to_string(),
                path: event.path.clone(),
                sample_message: truncate_sample(&event.message),
            });
        }

        // 2. Behavioral checks (brute-force 401/403 & rate abuse 429) in 60s sliding window
        if let Some(status) = event.status_code {
            if matches!(status, 401 | 403 | 429) && event.ip_hash.is_some() {
                return self.track_ip_status(event, ip_hash, status);
            }
        }

        None
    }

    fn track_ip_status(
        &mut self,
        event: &ParsedEvent,
        ip_hash: &str,
        status: u16,
    ) -> Option<SecurityFinding> {
        let entry = if let Some(existing) = self.ip_windows.get_mut(ip_hash) {
            existing
        } else {
            while self.ip_windows.len() >= MAX_TRACKED_IPS {
                if let Some(oldest_key) = self.ip_order.pop_front() {
                    self.ip_windows.remove(&oldest_key);
                } else {
                    break;
                }
            }
            let key: Arc<str> = Arc::from(ip_hash);
            self.ip_order.push_back(Arc::clone(&key));
            self.ip_windows.insert(
                key,
                IpWindow {
                    window_start_ms: event.ts_ms,
                    auth_fail_count: 0,
                    rate_limit_count: 0,
                    last_alert_auth_ms: 0,
                    last_alert_rate_ms: 0,
                },
            );
            self.ip_windows.get_mut(ip_hash)?
        };
        if event.ts_ms - entry.window_start_ms > WINDOW_MS || event.ts_ms < entry.window_start_ms {
            entry.window_start_ms = event.ts_ms;
            entry.auth_fail_count = 0;
            entry.rate_limit_count = 0;
        }

        if status == 401 || status == 403 {
            entry.auth_fail_count = entry.auth_fail_count.saturating_add(1);
            if entry.auth_fail_count >= BRUTE_FORCE_THRESHOLD
                && (event.ts_ms - entry.last_alert_auth_ms >= 5_000
                    || entry.auth_fail_count == BRUTE_FORCE_THRESHOLD)
            {
                entry.last_alert_auth_ms = event.ts_ms;
                return Some(SecurityFinding {
                    ts_ms: event.ts_ms,
                    service: event.service.clone(),
                    attack_type: "brute_force".to_string(),
                    severity: Severity::High,
                    ip_hash: ip_hash.to_string(),
                    path: event.path.clone(),
                    sample_message: format!(
                        "{} auth failures ({status}) from ip_hash={ip_hash} in <=60s",
                        entry.auth_fail_count
                    ),
                });
            }
        } else if status == 429 {
            entry.rate_limit_count = entry.rate_limit_count.saturating_add(1);
            if entry.rate_limit_count >= RATE_ABUSE_THRESHOLD
                && (event.ts_ms - entry.last_alert_rate_ms >= 5_000
                    || entry.rate_limit_count == RATE_ABUSE_THRESHOLD)
            {
                entry.last_alert_rate_ms = event.ts_ms;
                return Some(SecurityFinding {
                    ts_ms: event.ts_ms,
                    service: event.service.clone(),
                    attack_type: "rate_abuse".to_string(),
                    severity: Severity::Medium,
                    ip_hash: ip_hash.to_string(),
                    path: event.path.clone(),
                    sample_message: format!(
                        "{} rate-limited (429) requests from ip_hash={ip_hash} in <=60s",
                        entry.rate_limit_count
                    ),
                });
            }
        }

        None
    }
}

fn match_signatures(path: &str, message: &str) -> Option<(&'static str, Severity)> {
    let has_path = !path.is_empty();

    if (has_path && sqli_regex().is_match(path)) || sqli_regex().is_match(message) {
        return Some(("sqli", Severity::Critical));
    }
    if (has_path && traversal_regex().is_match(path)) || traversal_regex().is_match(message) {
        return Some(("path_traversal", Severity::High));
    }
    if (has_path && scanner_regex().is_match(path)) || scanner_regex().is_match(message) {
        return Some(("scanner_probe", Severity::Medium));
    }
    if (has_path && xss_regex().is_match(path)) || xss_regex().is_match(message) {
        return Some(("xss", Severity::High));
    }

    None
}

fn truncate_sample(msg: &str) -> String {
    if msg.len() <= 240 {
        return msg.to_string();
    }
    let mut end = 240;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &msg[..end])
}

fn sqli_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:union\s+(?:all\s+)?select|'\s*or\s+1\s*=\s*1|sleep\s*\(\s*\d+|benchmark\s*\(|(?:select|drop|insert|update|delete)\b[^;\n]{0,40}--|%27%20or%201%3d1)",
        )
        .expect("valid sqli regex")
    })
}

fn traversal_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)")
            .expect("valid traversal regex")
    })
}

fn scanner_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:/\.env(?:\b|$|\?)|/wp-admin\b|/wp-login\.php\b|/phpmyadmin\b|/\.git/(?:config|head)\b|/actuator/env\b)",
        )
        .expect("valid scanner regex")
    })
}

fn xss_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:<script\b|%3cscript|onerror\s*=|onload\s*=|javascript:)")
            .expect("valid xss regex")
    })
}
