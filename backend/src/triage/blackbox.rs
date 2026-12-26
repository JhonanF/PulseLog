use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use crate::model::{BlackboxEntry, ParsedEvent};

pub const MAX_BLACKBOX_SERVICES: usize = 200;
pub const MAX_ENTRIES_PER_SERVICE: usize = 50;
pub const DEFAULT_CONTEXT_WINDOW_MS: i64 = 5_000;
pub const DEFAULT_CONTEXT_LIMIT: usize = 5;

pub struct BlackboxBuffer {
    buffers: HashMap<Arc<str>, VecDeque<BlackboxEntry>>,
    service_order: VecDeque<Arc<str>>,
}

impl Default for BlackboxBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl BlackboxBuffer {
    pub fn new() -> Self {
        Self {
            buffers: HashMap::new(),
            service_order: VecDeque::new(),
        }
    }

    pub fn record(&mut self, event: &ParsedEvent) {
        let entry = BlackboxEntry {
            ts_ms: event.ts_ms,
            level: event.level,
            path: event.path.clone(),
            status_code: event.status_code,
            message: truncate_msg(&event.message, 200),
        };

        if let Some(deque) = self.buffers.get_mut(event.service.as_str()) {
            if deque.len() >= MAX_ENTRIES_PER_SERVICE {
                deque.pop_front();
            }
            deque.push_back(entry);
            return;
        }

        while self.buffers.len() >= MAX_BLACKBOX_SERVICES {
            if let Some(oldest) = self.service_order.pop_front() {
                self.buffers.remove(&oldest);
            } else {
                break;
            }
        }
        let key: Arc<str> = Arc::from(event.service.as_str());
        let mut deque = VecDeque::with_capacity(MAX_ENTRIES_PER_SERVICE);
        deque.push_back(entry);
        self.service_order.push_back(Arc::clone(&key));
        self.buffers.insert(key, deque);
    }

    pub fn snapshot_before(
        &self,
        service: &str,
        ts_ms: i64,
        window_ms: i64,
        max_items: usize,
    ) -> Vec<BlackboxEntry> {
        let Some(deque) = self.buffers.get(service) else {
            return Vec::new();
        };

        let min_ts = ts_ms.saturating_sub(window_ms);
        let mut items: Vec<BlackboxEntry> = deque
            .iter()
            .rev()
            .filter(|entry| entry.ts_ms >= min_ts && entry.ts_ms <= ts_ms)
            .take(max_items)
            .cloned()
            .collect();
        items.reverse();
        items
    }
}

pub fn format_github_issue_markdown(
    service: &str,
    fingerprint: &str,
    deploy_version: Option<&str>,
    occurrences: i64,
    message: &str,
    stacktrace: Option<&str>,
    context: &[BlackboxEntry],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "### Bug Incident: `{service}` (`{fingerprint}`)\n\n"
    ));
    if let Some(ver) = deploy_version {
        out.push_str(&format!("- **First seen in deploy:** `{ver}`\n"));
    }
    out.push_str(&format!("- **Occurrences:** {occurrences}\n"));
    out.push_str(&format!(
        "- **Message:** `{}`\n\n",
        message.replace('`', "'")
    ));

    if !context.is_empty() {
        out.push_str("#### Blackbox Context (preceding events)\n```text\n");
        for entry in context {
            let status = entry
                .status_code
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            let path = entry
                .path
                .as_deref()
                .map(|p| format!(" {p}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "{} {} {}{}: {}\n",
                entry.ts_ms,
                entry.level.as_str(),
                path.trim(),
                status,
                entry.message
            ));
        }
        out.push_str("```\n\n");
    }

    if let Some(stack) = stacktrace {
        out.push_str("#### Stacktrace\n```text\n");
        out.push_str(stack);
        if !stack.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n");
    }

    out
}

fn truncate_msg(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}
