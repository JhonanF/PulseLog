use std::sync::OnceLock;

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::{Map, Value};

use crate::model::{LogLevel, ParsedEvent};

pub struct RawParsedEvent {
    pub ts_ms: i64,
    pub service: String,
    pub env: String,
    pub level: LogLevel,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<u16>,
    pub latency_ms: Option<f64>,
    pub trace_id: Option<String>,
    pub user_ref: Option<String>,
    pub raw_ip: Option<String>,
    pub message: String,
    pub stacktrace: Option<String>,
    pub metadata_json: Option<String>,
    pub malformed: bool,
}

impl RawParsedEvent {
    pub fn into_parsed(
        self,
        ip_hash: Option<String>,
        pattern: String,
        fp: String,
        fp_u64: u64,
    ) -> ParsedEvent {
        ParsedEvent {
            ts_ms: self.ts_ms,
            service: self.service,
            env: self.env,
            level: self.level,
            method: self.method,
            path: self.path,
            status_code: self.status_code,
            latency_ms: self.latency_ms,
            trace_id: self.trace_id,
            user_ref: self.user_ref,
            ip_hash,
            raw_ip_for_runtime_hash: self.raw_ip,
            fingerprint: fp,
            pattern,
            fingerprint_u64: fp_u64,
            message: self.message,
            stacktrace: self.stacktrace,
            metadata_json: self.metadata_json,
            malformed: self.malformed,
        }
    }
}

pub fn parse_raw_event(
    primary_line: &str,
    stacktrace: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> RawParsedEvent {
    let trimmed = primary_line.trim_start_matches('\u{FEFF}').trim();

    // Stage 1: JSON structured log
    if trimmed.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            return parse_json_object(map, stacktrace, default_service, default_env, now_ms);
        }
        // Broken JSON -> malformed free-text event
        let mut evt = parse_free_text(trimmed, stacktrace, default_service, default_env, now_ms);
        evt.malformed = true;
        return evt;
    }

    // Stage 2: HTTP access logs (Nginx/Apache, Uvicorn/FastAPI, Express/Morgan)
    if let Some(evt) = parse_nginx_access(
        trimmed,
        stacktrace.clone(),
        default_service,
        default_env,
        now_ms,
    ) {
        return evt;
    }
    if let Some(evt) = parse_uvicorn_access(
        trimmed,
        stacktrace.clone(),
        default_service,
        default_env,
        now_ms,
    ) {
        return evt;
    }

    // Stage 3: Logfmt (at least 2 valid key=value pairs)
    if let Some(evt) = parse_logfmt(
        trimmed,
        stacktrace.clone(),
        default_service,
        default_env,
        now_ms,
    ) {
        return evt;
    }

    // Stage 4: Free text / syslog
    parse_free_text(trimmed, stacktrace, default_service, default_env, now_ms)
}

fn parse_json_object(
    mut map: Map<String, Value>,
    incoming_stack: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> RawParsedEvent {
    let ts_ms = take_ts(&mut map, &["ts_ms", "ts", "timestamp", "time"]).unwrap_or(now_ms);
    let service = take_string(&mut map, &["service", "app", "logger"])
        .unwrap_or_else(|| default_service.to_string());
    let env =
        take_string(&mut map, &["env", "environment"]).unwrap_or_else(|| default_env.to_string());

    let level = take_level(&mut map).unwrap_or(LogLevel::Info);
    let method = take_string(&mut map, &["method", "http_method"]).map(|m| m.to_ascii_uppercase());
    let path = take_string(&mut map, &["path", "url", "route", "endpoint"]);
    let status_code = take_u16(&mut map, &["status_code", "status", "code", "http_status"]);
    let latency_ms = take_latency_ms(&mut map);
    let trace_id = take_string(
        &mut map,
        &["trace_id", "request_id", "req_id", "correlation_id"],
    );
    let user_ref = take_string(&mut map, &["user_ref", "user_id", "uid"]);
    let raw_ip = take_string(&mut map, &["ip", "client_ip", "remote_addr"]);

    let json_stack = take_string(&mut map, &["stack", "stacktrace", "traceback", "err_stack"]);
    let stacktrace = merge_stacks(json_stack, incoming_stack);

    let message = take_string(&mut map, &["message", "msg", "error", "err"]).unwrap_or_else(|| {
        match (&method, &path, status_code) {
            (Some(m), Some(p), Some(s)) => format!("{m} {p} -> {s}"),
            _ => "structured event".to_string(),
        }
    });

    let effective_level = if status_code.is_some_and(|s| s >= 500) && level < LogLevel::Error {
        LogLevel::Error
    } else {
        level
    };

    let metadata_json = if map.is_empty() {
        None
    } else {
        serde_json::to_string(&Value::Object(map)).ok()
    };

    RawParsedEvent {
        ts_ms,
        service,
        env,
        level: effective_level,
        method,
        path,
        status_code,
        latency_ms,
        trace_id,
        user_ref,
        raw_ip,
        message,
        stacktrace,
        metadata_json,
        malformed: false,
    }
}

fn parse_nginx_access(
    line: &str,
    stacktrace: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> Option<RawParsedEvent> {
    let caps = nginx_regex().captures(line)?;
    let ip = caps.get(1).map(|m| m.as_str().to_string());
    let ts_ms = caps
        .get(2)
        .and_then(|m| parse_clf_timestamp(m.as_str()))
        .unwrap_or(now_ms);
    let method = caps.get(3).map(|m| m.as_str().to_ascii_uppercase());
    let path = caps.get(4).map(|m| m.as_str().to_string());
    let status_code = caps.get(5).and_then(|m| m.as_str().parse::<u16>().ok());
    let level = level_from_status(status_code);
    let latency_ms = extract_latency_ms(line);

    Some(RawParsedEvent {
        ts_ms,
        service: default_service.to_string(),
        env: default_env.to_string(),
        level,
        method,
        path,
        status_code,
        latency_ms,
        trace_id: extract_trace_id(line),
        user_ref: None,
        raw_ip: ip,
        message: line.to_string(),
        stacktrace,
        metadata_json: None,
        malformed: false,
    })
}

fn parse_uvicorn_access(
    line: &str,
    stacktrace: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> Option<RawParsedEvent> {
    let caps = uvicorn_regex().captures(line)?;
    let level_str = caps.get(1).map(|m| m.as_str()).unwrap_or("INFO");
    let ip = caps.get(2).map(|m| m.as_str().to_string());
    let method = caps.get(3).map(|m| m.as_str().to_ascii_uppercase());
    let path = caps.get(4).map(|m| m.as_str().to_string());
    let status_code = caps.get(5).and_then(|m| m.as_str().parse::<u16>().ok());
    let parsed_lvl = LogLevel::from_str_loose(level_str).unwrap_or(LogLevel::Info);
    let status_lvl = level_from_status(status_code);
    let level = parsed_lvl.max(status_lvl);

    Some(RawParsedEvent {
        ts_ms: extract_iso_timestamp(line).unwrap_or(now_ms),
        service: default_service.to_string(),
        env: default_env.to_string(),
        level,
        method,
        path,
        status_code,
        latency_ms: extract_latency_ms(line),
        trace_id: extract_trace_id(line),
        user_ref: None,
        raw_ip: ip,
        message: line.to_string(),
        stacktrace,
        metadata_json: None,
        malformed: false,
    })
}

fn parse_logfmt(
    line: &str,
    stacktrace: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> Option<RawParsedEvent> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for caps in logfmt_pair_regex().captures_iter(line) {
        let key = caps.get(1)?.as_str().to_ascii_lowercase();
        let val = caps
            .get(2)
            .or_else(|| caps.get(3))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        pairs.push((key, val));
    }

    if pairs.len() < 2 {
        return None;
    }

    let mut ts_ms = extract_iso_timestamp(line).unwrap_or(now_ms);
    let mut service = default_service.to_string();
    let mut env = default_env.to_string();
    let mut level = LogLevel::Info;
    let mut method: Option<String> = None;
    let mut path: Option<String> = None;
    let mut status_code: Option<u16> = None;
    let mut latency_ms: Option<f64> = None;
    let mut trace_id: Option<String> = None;
    let mut user_ref: Option<String> = None;
    let mut raw_ip: Option<String> = None;
    let mut message: Option<String> = None;
    let mut extras = Map::new();

    for (k, v) in pairs {
        match k.as_str() {
            "ts" | "ts_ms" | "time" | "timestamp" => {
                if let Some(parsed) = parse_timestamp_str(&v) {
                    ts_ms = parsed;
                }
            }
            "service" | "app" => service = v,
            "env" | "environment" => env = v,
            "level" | "lvl" | "severity" => {
                if let Some(l) = LogLevel::from_str_loose(&v) {
                    level = l;
                }
            }
            "method" => method = Some(v.to_ascii_uppercase()),
            "path" | "route" | "url" => path = Some(v),
            "status" | "status_code" | "code" => status_code = v.parse::<u16>().ok(),
            "latency_ms" | "duration_ms" => latency_ms = v.parse::<f64>().ok(),
            "latency" | "duration" => latency_ms = parse_duration_str(&v),
            "trace_id" | "req_id" | "request_id" => trace_id = Some(v),
            "user_id" | "user_ref" => user_ref = Some(v),
            "ip" | "client_ip" | "remote_addr" => raw_ip = Some(v),
            "msg" | "message" | "error" => message = Some(v),
            _ => {
                extras.insert(k, Value::String(v));
            }
        }
    }

    if status_code.is_some_and(|s| s >= 500) && level < LogLevel::Error {
        level = LogLevel::Error;
    }

    let metadata_json = if extras.is_empty() {
        None
    } else {
        serde_json::to_string(&Value::Object(extras)).ok()
    };

    Some(RawParsedEvent {
        ts_ms,
        service,
        env,
        level,
        method,
        path,
        status_code,
        latency_ms,
        trace_id,
        user_ref,
        raw_ip,
        message: message.unwrap_or_else(|| line.to_string()),
        stacktrace,
        metadata_json,
        malformed: false,
    })
}

fn parse_free_text(
    line: &str,
    stacktrace: Option<String>,
    default_service: &str,
    default_env: &str,
    now_ms: i64,
) -> RawParsedEvent {
    let malformed = has_control_garbage(line);
    let ts_ms = extract_iso_timestamp(line).unwrap_or(now_ms);
    let mut level = extract_level_keyword(line).unwrap_or(LogLevel::Info);
    let (method, path) = extract_http_method_path(line);
    let status_code = extract_status_code(line);
    let latency_ms = extract_latency_ms(line);
    let raw_ip = extract_ipv4(line);
    let trace_id = extract_trace_id(line);

    if (status_code.is_some_and(|s| s >= 500) || stacktrace.is_some()) && level < LogLevel::Error {
        level = LogLevel::Error;
    }

    RawParsedEvent {
        ts_ms,
        service: default_service.to_string(),
        env: default_env.to_string(),
        level,
        method,
        path,
        status_code,
        latency_ms,
        trace_id,
        user_ref: None,
        raw_ip,
        message: line.to_string(),
        stacktrace,
        metadata_json: None,
        malformed,
    }
}

fn has_control_garbage(line: &str) -> bool {
    if line.is_empty() {
        return false;
    }
    let bad = line
        .chars()
        .filter(|c| c.is_control() && *c != '\t' && *c != '\n' && *c != '\r')
        .count();
    let replacement = line.chars().filter(|c| *c == '\u{FFFD}').count();
    (bad + replacement) * 10 > line.chars().count().max(1)
}

fn level_from_status(status: Option<u16>) -> LogLevel {
    match status {
        Some(500..=599) => LogLevel::Error,
        Some(400..=499) => LogLevel::Warn,
        _ => LogLevel::Info,
    }
}

fn merge_stacks(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(format!("{x}\n{y}")),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn take_string(map: &mut Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = map.remove(*k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return Some(s),
                Value::Number(n) => return Some(n.to_string()),
                Value::Bool(b) => return Some(b.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn take_u16(map: &mut Map<String, Value>, keys: &[&str]) -> Option<u16> {
    for k in keys {
        if let Some(v) = map.remove(*k) {
            match v {
                Value::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        return u16::try_from(u).ok();
                    }
                }
                Value::String(s) => {
                    if let Ok(u) = s.trim().parse::<u16>() {
                        return Some(u);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn take_latency_ms(map: &mut Map<String, Value>) -> Option<f64> {
    for k in [
        "latency_ms",
        "duration_ms",
        "elapsed_ms",
        "response_time_ms",
    ] {
        if let Some(v) = map.remove(k) {
            if let Some(f) = v.as_f64() {
                return Some(f);
            }
            if let Some(s) = v.as_str() {
                return parse_duration_str(s);
            }
        }
    }
    for k in ["latency", "duration", "elapsed"] {
        if let Some(v) = map.remove(k) {
            if let Some(s) = v.as_str() {
                return parse_duration_str(s);
            }
            if let Some(f) = v.as_f64() {
                return Some(f);
            }
        }
    }
    None
}

fn take_level(map: &mut Map<String, Value>) -> Option<LogLevel> {
    for k in ["level", "lvl", "severity"] {
        if let Some(v) = map.remove(k) {
            match v {
                Value::String(s) => return LogLevel::from_str_loose(&s),
                // Pino numeric levels (10=trace, 20=debug, 30=info, 40=warn, 50=error, 60=fatal)
                Value::Number(n) => {
                    return match n.as_u64().unwrap_or(30) {
                        0..=25 => Some(LogLevel::Debug),
                        26..=35 => Some(LogLevel::Info),
                        36..=45 => Some(LogLevel::Warn),
                        46..=55 => Some(LogLevel::Error),
                        _ => Some(LogLevel::Fatal),
                    };
                }
                _ => {}
            }
        }
    }
    None
}

fn take_ts(map: &mut Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(v) = map.remove(*k) {
            match v {
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        // Heuristic: seconds vs milliseconds
                        return Some(if i < 10_000_000_000 { i * 1000 } else { i });
                    }
                }
                Value::String(s) => {
                    if let Some(parsed) = parse_timestamp_str(&s) {
                        return Some(parsed);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn parse_timestamp_str(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if let Ok(num) = trimmed.parse::<i64>() {
        return Some(if num < 10_000_000_000 {
            num * 1000
        } else {
            num
        });
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc).timestamp_millis());
        }
    }
    None
}

fn parse_clf_timestamp(s: &str) -> Option<i64> {
    DateTime::parse_from_str(s.trim(), "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn extract_iso_timestamp(line: &str) -> Option<i64> {
    let m = iso_ts_regex().find(line)?;
    parse_timestamp_str(m.as_str())
}

fn extract_level_keyword(line: &str) -> Option<LogLevel> {
    let caps = level_kw_regex().captures(line)?;
    LogLevel::from_str_loose(caps.get(1)?.as_str())
}

fn extract_http_method_path(line: &str) -> (Option<String>, Option<String>) {
    if let Some(caps) = http_req_regex().captures(line) {
        let method = caps.get(1).map(|m| m.as_str().to_ascii_uppercase());
        let path = caps.get(2).map(|m| m.as_str().to_string());
        return (method, path);
    }
    (None, None)
}

fn extract_status_code(line: &str) -> Option<u16> {
    let caps = status_regex().captures(line)?;
    caps.get(1)?.as_str().parse::<u16>().ok()
}

fn extract_latency_ms(line: &str) -> Option<f64> {
    let caps = latency_regex().captures(line)?;
    let num = caps.get(1)?.as_str().parse::<f64>().ok()?;
    let unit = caps.get(2)?.as_str().to_ascii_lowercase();
    if unit == "s" {
        Some(num * 1000.0)
    } else {
        Some(num)
    }
}

fn parse_duration_str(s: &str) -> Option<f64> {
    let trimmed = s.trim().to_ascii_lowercase();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        return ms.trim().parse::<f64>().ok();
    }
    if let Some(sec) = trimmed.strip_suffix('s') {
        return sec.trim().parse::<f64>().ok().map(|v| v * 1000.0);
    }
    trimmed.parse::<f64>().ok()
}

fn extract_ipv4(line: &str) -> Option<String> {
    ipv4_regex().find(line).map(|m| m.as_str().to_string())
}

fn extract_trace_id(line: &str) -> Option<String> {
    let caps = trace_id_regex().captures(line)?;
    caps.get(1).map(|m| m.as_str().to_string())
}

fn nginx_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP/[^"]+"\s+(\d{3})\b"#,
        )
        .expect("valid nginx regex")
    })
}

fn uvicorn_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(INFO|WARNING|ERROR|CRITICAL|DEBUG):\s+(\d{1,3}(?:\.\d{1,3}){3}):\d+\s+-\s+"([A-Z]+)\s+(\S+)\s+HTTP/[^"]+"\s+(\d{3})\b"#,
        )
        .expect("valid uvicorn regex")
    })
}

fn logfmt_pair_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:^|\s)([a-zA-Z_][a-zA-Z0-9_.-]*)=(?:"([^"]*)"|([^\s"]+))"#)
            .expect("valid logfmt regex")
    })
}

fn iso_ts_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
            .expect("valid iso ts regex")
    })
}

fn level_kw_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(FATAL|CRITICAL|CRIT|PANIC|ERROR|ERR|WARNING|WARN|INFO|DEBUG|TRACE)\b")
            .expect("valid level kw regex")
    })
}

fn http_req_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)")
            .expect("valid http req regex")
    })
}

fn status_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:status(?:_code)?[=:\s]+|HTTP\s+)([1-5]\d{2})\b")
            .expect("valid status regex")
    })
}

fn latency_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(\d+(?:\.\d+)?)\s*(ms|s)\b").expect("valid latency regex"))
}

fn ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex"))
}

fn trace_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:trace_id|request_id|req_id)[=:\s]+([A-Za-z0-9_-]{4,64})")
            .expect("valid trace id regex")
    })
}
