use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::model::{AnomalyFinding, LogLevel, ParsedEvent, Severity};

pub const MAX_EWMA_KEYS: usize = 2_000;
pub const MAX_TRACKED_SERVICES: usize = 2_000;
pub const MAX_NOVELTY_FINGERPRINTS: usize = 50_000;
const EWMA_ALPHA: f64 = 0.1;
const EWMA_WARMUP: u64 = 10;
const NOVELTY_WARMUP: u64 = 20;

struct EwmaState {
    count: u64,
    mean: f64,
    variance: f64,
}

impl EwmaState {
    fn new(first: f64) -> Self {
        Self {
            count: 1,
            mean: first,
            variance: 0.0,
        }
    }

    fn std_dev(&self) -> f64 {
        self.variance.max(0.0).sqrt()
    }

    fn update(&mut self, value: f64) {
        self.count = self.count.saturating_add(1);
        let diff = value - self.mean;
        self.mean += EWMA_ALPHA * diff;
        let updated_var = (1.0 - EWMA_ALPHA) * (self.variance + EWMA_ALPHA * diff * diff);
        self.variance = updated_var;
    }
}

pub struct AnomalyDetector {
    ewma: HashMap<(Arc<str>, Arc<str>), EwmaState>,
    ewma_order: VecDeque<(Arc<str>, Arc<str>)>,
    service_counts: HashMap<Arc<str>, u64>,
    service_order: VecDeque<Arc<str>>,
    seen_fps: HashSet<u64>,
    seen_fp_order: VecDeque<u64>,
}

impl Default for AnomalyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyDetector {
    pub fn new() -> Self {
        Self {
            ewma: HashMap::new(),
            ewma_order: VecDeque::new(),
            service_counts: HashMap::new(),
            service_order: VecDeque::new(),
            seen_fps: HashSet::new(),
            seen_fp_order: VecDeque::new(),
        }
    }

    pub fn tracked_service_count(&self) -> usize {
        self.service_counts.len()
    }

    pub fn inspect(&mut self, event: &ParsedEvent) -> Option<AnomalyFinding> {
        let current_svc_count = self.increment_service_count(&event.service);

        // 1. Malformed / broken JSON / binary garbage line
        if event.malformed {
            self.record_fingerprint(event.fingerprint_u64);
            return Some(AnomalyFinding {
                ts_ms: event.ts_ms,
                service: event.service.clone(),
                anomaly_kind: "malformed_line".to_string(),
                severity: Severity::Medium,
                score: 1.0,
                reason: "Malformed payload, broken JSON, or non-printable binary characters"
                    .to_string(),
                path: event.path.clone(),
                sample_message: truncate_sample(&event.message),
            });
        }

        // 2. EWMA latency spike on 2xx/3xx responses (silent degradation)
        if let Some(latency_ms) = event.latency_ms {
            if event.status_code.is_some_and(|s| (200..=399).contains(&s)) && latency_ms > 0.0 {
                let key = (
                    Arc::<str>::from(event.service.as_str()),
                    Arc::<str>::from(event.path.as_deref().unwrap_or("/")),
                );
                if let Some(finding) = self.check_and_update_ewma(event, key, latency_ms) {
                    self.record_fingerprint(event.fingerprint_u64);
                    return Some(finding);
                }
            }
        }

        // 3. Novelty pattern after warmup (new WARN or unusual unseen pattern)
        let is_new = self.record_fingerprint(event.fingerprint_u64);
        if is_new && current_svc_count > NOVELTY_WARMUP && event.level >= LogLevel::Warn {
            return Some(AnomalyFinding {
                ts_ms: event.ts_ms,
                service: event.service.clone(),
                anomaly_kind: "novel_pattern".to_string(),
                severity: Severity::Low,
                score: 1.0,
                reason: format!(
                    "First-time {} pattern observed for service '{}' after {} events",
                    event.level.as_str(),
                    event.service,
                    current_svc_count
                ),
                path: event.path.clone(),
                sample_message: truncate_sample(&event.message),
            });
        }

        None
    }

    fn increment_service_count(&mut self, service: &str) -> u64 {
        if let Some(count) = self.service_counts.get_mut(service) {
            *count = count.saturating_add(1);
            return *count;
        }
        while self.service_counts.len() >= MAX_TRACKED_SERVICES {
            if let Some(oldest) = self.service_order.pop_front() {
                self.service_counts.remove(&oldest);
            } else {
                break;
            }
        }
        let key: Arc<str> = Arc::from(service);
        self.service_order.push_back(Arc::clone(&key));
        self.service_counts.insert(key, 1);
        1
    }

    fn check_and_update_ewma(
        &mut self,
        event: &ParsedEvent,
        key: (Arc<str>, Arc<str>),
        latency_ms: f64,
    ) -> Option<AnomalyFinding> {
        if let Some(state) = self.ewma.get_mut(&key) {
            let finding = if state.count >= EWMA_WARMUP {
                let std_dev = state.std_dev().max(25.0);
                let threshold = state.mean + 3.0 * std_dev;
                if latency_ms > threshold && latency_ms >= 200.0 && latency_ms >= state.mean * 2.5 {
                    let z_score = (latency_ms - state.mean) / std_dev;
                    Some(AnomalyFinding {
                        ts_ms: event.ts_ms,
                        service: event.service.clone(),
                        anomaly_kind: "latency_spike".to_string(),
                        severity: if z_score >= 6.0 {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        score: z_score,
                        reason: format!(
                            "2xx/3xx latency {:.1}ms exceeded EWMA baseline {:.1}ms (z={:.1})",
                            latency_ms, state.mean, z_score
                        ),
                        path: event.path.clone(),
                        sample_message: truncate_sample(&event.message),
                    })
                } else {
                    None
                }
            } else {
                None
            };

            // Only update baseline on non-extreme spikes so one outage doesn't poison baseline
            if finding.is_none() {
                state.update(latency_ms);
            }
            return finding;
        }

        while self.ewma.len() >= MAX_EWMA_KEYS {
            if let Some(oldest) = self.ewma_order.pop_front() {
                self.ewma.remove(&oldest);
            } else {
                break;
            }
        }
        self.ewma_order
            .push_back((Arc::clone(&key.0), Arc::clone(&key.1)));
        self.ewma.insert(key, EwmaState::new(latency_ms));
        None
    }

    fn record_fingerprint(&mut self, fp: u64) -> bool {
        if self.seen_fps.contains(&fp) {
            return false;
        }
        while self.seen_fps.len() >= MAX_NOVELTY_FINGERPRINTS {
            if let Some(oldest) = self.seen_fp_order.pop_front() {
                self.seen_fps.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen_fps.insert(fp);
        self.seen_fp_order.push_back(fp);
        true
    }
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
