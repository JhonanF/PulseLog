use std::time::Duration;

use hmac::{Hmac, Mac};
use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::Url;

use crate::alerts::ssrf::validate_url_and_dns;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    Telegram,
    Discord,
    Webhook,
}

impl ChannelKind {
    pub fn from_url(url: &Url) -> Self {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let path = url.path().to_ascii_lowercase();
        if host == "api.telegram.org" {
            ChannelKind::Telegram
        } else if (host == "discord.com" || host == "discordapp.com")
            && path.starts_with("/api/webhooks")
        {
            ChannelKind::Discord
        } else {
            ChannelKind::Webhook
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertNotification {
    pub rule_id: String,
    pub rule_name: String,
    pub service: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub ts_ms: i64,
}

pub fn build_http_client() -> Client {
    Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("failed to build reqwest client")
}

pub fn sign_hmac_sha256(secret: &str, payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

pub fn verify_hmac_sha256(secret: &str, payload: &[u8], signature_header: &str) -> bool {
    let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(payload);
    let expected = mac.finalize().into_bytes();
    if provided.len() != expected.len() {
        return false;
    }
    bool::from(expected.as_slice().ct_eq(&provided))
}

pub fn format_channel_payload(url: &Url, notif: &AlertNotification) -> Value {
    match ChannelKind::from_url(url) {
        ChannelKind::Telegram => {
            let text = format!(
                "*[{}] {}*\nservice: `{}`\n{}",
                notif.severity, notif.title, notif.service, notif.summary
            );
            let chat_id = url
                .query_pairs()
                .find(|(k, _)| k == "chat_id")
                .map(|(_, v)| v.into_owned());
            match chat_id {
                Some(id) => json!({
                    "chat_id": id,
                    "text": text,
                    "parse_mode": "Markdown"
                }),
                None => json!({
                    "text": text,
                    "parse_mode": "Markdown"
                }),
            }
        }
        ChannelKind::Discord => {
            let color = match notif.severity.as_str() {
                "CRITICAL" => 15_158_332,
                "HIGH" => 15_105_570,
                _ => 3_447_003,
            };
            json!({
                "content": format!("**[{}]** {}", notif.severity, notif.title),
                "embeds": [{
                    "title": format!("{} ({})", notif.rule_name, notif.service),
                    "description": notif.summary,
                    "color": color
                }]
            })
        }
        ChannelKind::Webhook => json!({
            "event": "pulselog.alert",
            "rule_id": notif.rule_id,
            "rule_name": notif.rule_name,
            "service": notif.service,
            "severity": notif.severity,
            "title": notif.title,
            "summary": notif.summary,
            "ts_ms": notif.ts_ms
        }),
    }
}

pub async fn deliver_notification(
    client: &Client,
    webhook_url: &str,
    secret: &str,
    notif: &AlertNotification,
    allow_private: bool,
) -> Result<String, String> {
    let url = validate_url_and_dns(webhook_url, allow_private).await?;
    let payload = format_channel_payload(&url, notif);
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let signature = sign_hmac_sha256(secret, &body);

    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .header("x-pulselog-signature", signature)
        .body(body.clone())
        .send()
        .await
        .map_err(|e| format!("webhook delivery failed: {e}"))?;

    let payload_str = String::from_utf8(body).unwrap_or_default();
    if !resp.status().is_success() {
        return Err(format!("webhook returned HTTP {}", resp.status().as_u16()));
    }

    Ok(payload_str)
}
