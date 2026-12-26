pub mod channels;
pub mod evaluator;
pub mod ssrf;

pub use channels::{
    build_http_client, deliver_notification, format_channel_payload, sign_hmac_sha256,
    verify_hmac_sha256, AlertNotification, ChannelKind,
};
pub use evaluator::{
    compute_daily_digest, evaluate_rules_once, AlertHistoryRow, AlertRuleRow, DailyDigest,
    WindowRuleMetrics,
};
pub use ssrf::{is_forbidden_ip, validate_url_and_dns, validate_url_syntax};
