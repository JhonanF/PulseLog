pub mod anomaly;
pub mod blackbox;
pub mod security;

use std::collections::HashSet;

use crate::model::{Lane, LogLevel, ParsedEvent, SecretLeakFinding, TriagedEvent};

pub use anomaly::AnomalyDetector;
pub use blackbox::{
    format_github_issue_markdown, BlackboxBuffer, DEFAULT_CONTEXT_LIMIT, DEFAULT_CONTEXT_WINDOW_MS,
};
pub use security::SecurityDetector;

const STATIC_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf",
];

pub struct TriageEngine {
    noise_paths: HashSet<String>,
    security: SecurityDetector,
    anomaly: AnomalyDetector,
    blackbox: BlackboxBuffer,
}

impl TriageEngine {
    pub fn new(noise_paths: Vec<String>) -> Self {
        Self {
            noise_paths: noise_paths.into_iter().collect(),
            security: SecurityDetector::new(),
            anomaly: AnomalyDetector::new(),
            blackbox: BlackboxBuffer::new(),
        }
    }

    pub fn triage(&mut self, event: ParsedEvent, leaks: Vec<SecretLeakFinding>) -> TriagedEvent {
        let has_leaks = !leaks.is_empty();

        // Always inspect security first so attackers probing /health?cmd=../ aren't dropped as noise
        let security_finding = self.security.inspect(&event);

        // 1. Noise lane
        if !has_leaks && security_finding.is_none() && self.is_noise(&event) {
            return TriagedEvent {
                event,
                lane: Lane::Noise,
                repeat_count: 1,
                leaks,
                security: None,
                anomaly: None,
                blackbox_context: None,
            };
        }

        // 2. Security lane
        if let Some(sec) = security_finding {
            let ctx = self.blackbox.snapshot_before(
                &event.service,
                event.ts_ms,
                DEFAULT_CONTEXT_WINDOW_MS,
                DEFAULT_CONTEXT_LIMIT,
            );
            self.blackbox.record(&event);
            return TriagedEvent {
                event,
                lane: Lane::Security,
                repeat_count: 1,
                leaks,
                security: Some(sec),
                anomaly: None,
                blackbox_context: if ctx.is_empty() { None } else { Some(ctx) },
            };
        }

        // 3. Bugs lane
        if event.level >= LogLevel::Error
            || event.status_code.is_some_and(|s| s >= 500)
            || event.stacktrace.is_some()
        {
            let ctx = self.blackbox.snapshot_before(
                &event.service,
                event.ts_ms,
                DEFAULT_CONTEXT_WINDOW_MS,
                DEFAULT_CONTEXT_LIMIT,
            );
            self.blackbox.record(&event);
            return TriagedEvent {
                event,
                lane: Lane::Bugs,
                repeat_count: 1,
                leaks,
                security: None,
                anomaly: None,
                blackbox_context: if ctx.is_empty() { None } else { Some(ctx) },
            };
        }

        // 4. Anomalies lane ("los raros")
        if let Some(anom) = self.anomaly.inspect(&event) {
            let ctx = self.blackbox.snapshot_before(
                &event.service,
                event.ts_ms,
                DEFAULT_CONTEXT_WINDOW_MS,
                DEFAULT_CONTEXT_LIMIT,
            );
            self.blackbox.record(&event);
            return TriagedEvent {
                event,
                lane: Lane::Anomalies,
                repeat_count: 1,
                leaks,
                security: None,
                anomaly: Some(anom),
                blackbox_context: if ctx.is_empty() { None } else { Some(ctx) },
            };
        }

        // 5. Traffic lane
        self.blackbox.record(&event);
        TriagedEvent {
            event,
            lane: Lane::Traffic,
            repeat_count: 1,
            leaks,
            security: None,
            anomaly: None,
            blackbox_context: None,
        }
    }

    fn is_noise(&self, event: &ParsedEvent) -> bool {
        if event.malformed || event.stacktrace.is_some() {
            return false;
        }
        if event.level == LogLevel::Debug && event.status_code.is_none_or(|s| s < 400) {
            return true;
        }
        if let Some(status) = event.status_code {
            if (200..=399).contains(&status) && event.latency_ms.unwrap_or(0.0) < 500.0 {
                if let Some(path) = event.path.as_deref() {
                    let clean_path = path.split('?').next().unwrap_or(path);
                    let lower = clean_path.to_ascii_lowercase();
                    if self.noise_paths.contains(clean_path) {
                        return true;
                    }
                    if STATIC_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
                        return true;
                    }
                }
            }
        }
        false
    }
}
