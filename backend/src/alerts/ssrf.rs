use std::net::IpAddr;

use url::{Host, Url};

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || is_ula || is_link_local
        }
    }
}

pub fn validate_url_syntax(raw: &str, allow_private: bool) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("invalid webhook URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(format!("unsupported webhook URL scheme: {other}")),
    }

    let host = url
        .host()
        .ok_or_else(|| "webhook URL must include a host".to_string())?;

    if !allow_private {
        match host {
            Host::Domain(domain) => {
                let lower = domain.to_ascii_lowercase();
                if lower == "localhost"
                    || lower.ends_with(".localhost")
                    || lower.ends_with(".local")
                    || lower.ends_with(".internal")
                {
                    return Err("webhook URL host is forbidden (private/local domain)".to_string());
                }
            }
            Host::Ipv4(v4) => {
                if is_forbidden_ip(IpAddr::V4(v4)) {
                    return Err("webhook URL IP is forbidden (private/reserved)".to_string());
                }
            }
            Host::Ipv6(v6) => {
                if is_forbidden_ip(IpAddr::V6(v6)) {
                    return Err("webhook URL IP is forbidden (private/reserved)".to_string());
                }
            }
        }
    }

    Ok(url)
}

pub async fn validate_url_and_dns(raw: &str, allow_private: bool) -> Result<Url, String> {
    let url = validate_url_syntax(raw, allow_private)?;
    if allow_private {
        return Ok(url);
    }

    let host = url
        .host_str()
        .ok_or_else(|| "webhook URL missing host".to_string())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "webhook URL missing port".to_string())?;

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("failed to resolve webhook host '{host}': {e}"))?;

    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "webhook host '{host}' resolved to forbidden IP {}",
                addr.ip()
            ));
        }
    }

    if !resolved_any {
        return Err(format!("webhook host '{host}' resolved to no addresses"));
    }

    Ok(url)
}
