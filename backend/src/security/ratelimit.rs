use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

pub const MAX_RATE_LIMIT_KEYS: usize = 10_000;
const WINDOW_MS: i64 = 60_000;

struct RateWindow {
    window_start_ms: i64,
    count: u32,
}

pub struct BoundedRateLimiter {
    limit_per_min: u32,
    windows: HashMap<Arc<str>, RateWindow>,
    order: VecDeque<Arc<str>>,
}

impl BoundedRateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min: limit_per_min.max(1),
            windows: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn tracked_keys(&self) -> usize {
        self.windows.len()
    }

    pub fn check(&mut self, key_id: &str, now_ms: i64) -> bool {
        if let Some(entry) = self.windows.get_mut(key_id) {
            if now_ms - entry.window_start_ms >= WINDOW_MS || now_ms < entry.window_start_ms {
                entry.window_start_ms = now_ms;
                entry.count = 1;
                return true;
            }
            if entry.count >= self.limit_per_min {
                return false;
            }
            entry.count = entry.count.saturating_add(1);
            return true;
        }

        while self.windows.len() >= MAX_RATE_LIMIT_KEYS {
            if let Some(oldest) = self.order.pop_front() {
                self.windows.remove(&oldest);
            } else {
                break;
            }
        }
        let key: Arc<str> = Arc::from(key_id);
        self.order.push_back(Arc::clone(&key));
        self.windows.insert(
            key,
            RateWindow {
                window_start_ms: now_ms,
                count: 1,
            },
        );
        true
    }
}
