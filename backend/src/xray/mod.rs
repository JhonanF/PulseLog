pub mod fingerprint;
pub mod multiline;
pub mod parser;
pub mod redact;

use crate::model::{ParsedEvent, SecretLeakFinding};

pub use fingerprint::normalize_and_fingerprint;
pub use multiline::MultilineAssembler;
pub use parser::parse_raw_event;
pub use redact::{hash_ip, SecretHit, SecretScanner};

pub struct XRayEngine {
    scanner: SecretScanner,
    ip_salt: String,
}

impl XRayEngine {
    pub fn new(ip_salt: impl Into<String>) -> Self {
        Self {
            scanner: SecretScanner::new(),
            ip_salt: ip_salt.into(),
        }
    }

    pub fn inspect(
        &self,
        primary_line: &str,
        stacktrace: Option<String>,
        default_service: &str,
        default_env: &str,
        now_ms: i64,
    ) -> (ParsedEvent, Vec<SecretLeakFinding>) {
        let mut raw = parse_raw_event(
            primary_line,
            stacktrace,
            default_service,
            default_env,
            now_ms,
        );
        let mut leaks: Vec<SecretLeakFinding> = Vec::new();

        // Redact path first once so every leak finding reuses the safe path without extra regex runs
        let safe_path = if let Some(path) = raw.path.take() {
            let (redacted_path, path_hits) = self.scanner.scan_and_redact(&path);
            record_leaks(
                &mut leaks,
                &raw.service,
                &redacted_path,
                raw.ts_ms,
                path_hits,
            );
            raw.path = Some(redacted_path.clone());
            redacted_path
        } else {
            String::new()
        };

        let (redacted_msg, msg_hits) = self.scanner.scan_and_redact(&raw.message);
        raw.message = redacted_msg;
        record_leaks(&mut leaks, &raw.service, &safe_path, raw.ts_ms, msg_hits);

        if let Some(stack) = raw.stacktrace.take() {
            let (redacted_stack, stack_hits) = self.scanner.scan_and_redact(&stack);
            raw.stacktrace = Some(redacted_stack);
            record_leaks(&mut leaks, &raw.service, &safe_path, raw.ts_ms, stack_hits);
        }

        if let Some(meta) = raw.metadata_json.take() {
            let (redacted_meta, meta_hits) = self.scanner.scan_and_redact(&meta);
            raw.metadata_json = Some(redacted_meta);
            record_leaks(&mut leaks, &raw.service, &safe_path, raw.ts_ms, meta_hits);
        }

        let ip_hash = raw.raw_ip.as_deref().map(|ip| hash_ip(ip, &self.ip_salt));

        let (pattern, fp_hex, fp_u64) = normalize_and_fingerprint(&raw.service, &raw.message);
        let parsed = raw.into_parsed(ip_hash, pattern, fp_hex, fp_u64);

        (parsed, leaks)
    }
}

fn record_leaks(
    leaks: &mut Vec<SecretLeakFinding>,
    service: &str,
    safe_path: &str,
    ts_ms: i64,
    hits: Vec<SecretHit>,
) {
    if hits.is_empty() {
        return;
    }

    for hit in hits {
        leaks.push(SecretLeakFinding {
            service: service.to_string(),
            path: safe_path.to_string(),
            secret_kind: hit.kind.to_string(),
            redacted_sample: hit.redacted_sample,
            ts_ms,
        });
    }
}
