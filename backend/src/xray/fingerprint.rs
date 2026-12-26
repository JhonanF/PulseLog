use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

pub fn normalize_and_fingerprint(service: &str, message: &str) -> (String, String, u64) {
    let mut normalized = message.trim().to_string();

    normalized = uuid_regex().replace_all(&normalized, "<UUID>").into_owned();
    normalized = iso_ts_regex().replace_all(&normalized, "<TS>").into_owned();
    normalized = email_regex()
        .replace_all(&normalized, "<EMAIL>")
        .into_owned();
    normalized = ipv4_regex().replace_all(&normalized, "<IP>").into_owned();
    normalized = hex_regex().replace_all(&normalized, "<HEX>").into_owned();
    normalized = number_regex()
        .replace_all(&normalized, "<NUM>")
        .into_owned();
    normalized = whitespace_regex()
        .replace_all(&normalized, " ")
        .trim()
        .to_string();

    let mut hasher = Sha256::new();
    hasher.update(service.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();

    let fp_hex = hex::encode(&digest[..8]);
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&digest[..8]);
    let fp_u64 = u64::from_be_bytes(id_bytes);

    (normalized, fp_hex, fp_u64)
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("valid uuid regex")
    })
}

fn iso_ts_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
            .expect("valid iso ts regex")
    })
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b").expect("valid email regex")
    })
}

fn ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b").expect("valid ipv4 regex")
    })
}

fn hex_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:0x)?[0-9a-fA-F]{8,}\b").expect("valid hex regex"))
}

fn number_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d+(?:\.\d+)?\b").expect("valid number regex"))
}

fn whitespace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("valid whitespace regex"))
}
