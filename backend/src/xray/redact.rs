use std::sync::OnceLock;

use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
    pub kind: &'static str,
    pub redacted_sample: String,
}

pub struct SecretScanner;

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanner {
    pub fn new() -> Self {
        Self
    }

    pub fn scan_and_redact(&self, input: &str) -> (String, Vec<SecretHit>) {
        let mut current = input.to_string();
        let mut hits: Vec<SecretHit> = Vec::new();

        current = apply_rule(&current, jwt_regex(), "JWT", &mut hits, |_, _| {
            "[REDACTED:JWT]".to_string()
        });
        current = apply_rule(&current, stripe_regex(), "STRIPE_KEY", &mut hits, |_, _| {
            "[REDACTED:STRIPE_KEY]".to_string()
        });
        current = apply_rule(&current, aws_regex(), "AWS_KEY", &mut hits, |_, _| {
            "[REDACTED:AWS_KEY]".to_string()
        });
        current = apply_rule(
            &current,
            github_regex(),
            "GITHUB_TOKEN",
            &mut hits,
            |_, _| "[REDACTED:GITHUB_TOKEN]".to_string(),
        );
        current = apply_rule(
            &current,
            bearer_regex(),
            "BEARER_TOKEN",
            &mut hits,
            |caps, _| format!("{} [REDACTED:BEARER_TOKEN]", &caps[1]),
        );
        current = apply_rule(
            &current,
            kv_secret_regex(),
            "KV_SECRET",
            &mut hits,
            |caps, _| format!("{}=[REDACTED:KV_SECRET]", &caps[1]),
        );
        current = apply_rule(
            &current,
            auth_header_regex(),
            "AUTH_HEADER",
            &mut hits,
            |caps, _| format!("{}: [REDACTED:AUTH_HEADER]", &caps[1]),
        );

        (current, hits)
    }
}

fn apply_rule<F>(
    input: &str,
    regex: &Regex,
    kind: &'static str,
    hits: &mut Vec<SecretHit>,
    replacer: F,
) -> String
where
    F: Fn(&Captures<'_>, &'static str) -> String,
{
    if !regex.is_match(input) {
        return input.to_string();
    }

    let mut matched = false;
    let out = regex
        .replace_all(input, |caps: &Captures<'_>| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            // Avoid double-reporting an already-redacted placeholder
            if kind == "KV_SECRET" || kind == "AUTH_HEADER" || kind == "BEARER_TOKEN" {
                let tail_idx = caps
                    .get(2)
                    .map(|m| m.start() - caps.get(0).expect("group 0").start());
                if let Some(idx) = tail_idx {
                    if full[idx..].contains("[REDACTED:") {
                        return full.to_string();
                    }
                }
            }
            matched = true;
            replacer(caps, kind)
        })
        .into_owned();

    if matched {
        let sample = build_safe_sample(&out, kind);
        hits.push(SecretHit {
            kind,
            redacted_sample: sample,
        });
    }

    out
}

fn build_safe_sample(redacted_text: &str, kind: &str) -> String {
    let marker = format!("[REDACTED:{kind}]");
    if let Some(pos) = redacted_text.find(&marker) {
        let start = pos.saturating_sub(24);
        let end = (pos + marker.len() + 24).min(redacted_text.len());
        let mut s = start;
        while s < redacted_text.len() && !redacted_text.is_char_boundary(s) {
            s += 1;
        }
        let mut e = end;
        while e > s && !redacted_text.is_char_boundary(e) {
            e -= 1;
        }
        return redacted_text[s..e].replace(['\n', '\r'], " ");
    }
    marker
}

pub fn hash_ip(ip: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(ip.trim().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
            .expect("valid jwt regex")
    })
}

fn stripe_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b").expect("valid stripe regex")
    })
}

fn aws_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid aws regex"))
}

fn github_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")
            .expect("valid github token regex")
    })
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{12,})").expect("valid bearer regex")
    })
}

fn kv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|pwd|api_key|apikey|secret|client_secret)\s*[:=]\s*["']?([^"'\s,;}\]]{4,})["']?"#,
        )
        .expect("valid kv secret regex")
    })
}

fn auth_header_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(authorization)\s*:\s*([^,\n\r;}]{6,})")
            .expect("valid auth header regex")
    })
}
