use std::sync::OnceLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use regex::Regex;
use rusqlite::types::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathFilter {
    Exact(String),
    Prefix(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFilter {
    Eq(u16),
    Gt(u16),
    Gte(u16),
    Lt(u16),
    Lte(u16),
    Range(u16, u16),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LatencyFilter {
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QueryAst {
    pub services: Vec<String>,
    pub envs: Vec<String>,
    pub lanes: Vec<String>,
    pub levels: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<PathFilter>,
    pub trace_id: Option<String>,
    pub user_ref: Option<String>,
    pub fingerprint: Option<String>,
    pub status_filters: Vec<StatusFilter>,
    pub latency_filters: Vec<LatencyFilter>,
    pub json_filters: Vec<(String, String)>,
    pub fts_terms: Vec<String>,
}

impl QueryAst {
    pub fn to_sql_parts(
        &self,
        from_ms: Option<i64>,
        to_ms: Option<i64>,
        cursor: Option<(i64, i64)>,
    ) -> (bool, String, Vec<Value>) {
        let mut conditions: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        let uses_fts = !self.fts_terms.is_empty();
        if uses_fts {
            let expr = self
                .fts_terms
                .iter()
                .map(|term| quote_fts_term(term))
                .collect::<Vec<_>>()
                .join(" AND ");
            values.push(Value::Text(expr));
            conditions.push(format!("logs_fts MATCH ?{}", values.len()));
        }

        if let Some(from) = from_ms {
            values.push(Value::Integer(from));
            conditions.push(format!("l.ts_ms >= ?{}", values.len()));
        }
        if let Some(to) = to_ms {
            values.push(Value::Integer(to));
            conditions.push(format!("l.ts_ms <= ?{}", values.len()));
        }
        if let Some((cursor_ts, cursor_id)) = cursor {
            values.push(Value::Integer(cursor_ts));
            let p_ts1 = values.len();
            values.push(Value::Integer(cursor_ts));
            let p_ts2 = values.len();
            values.push(Value::Integer(cursor_id));
            let p_id = values.len();
            conditions.push(format!(
                "(l.ts_ms < ?{p_ts1} OR (l.ts_ms = ?{p_ts2} AND l.id < ?{p_id}))"
            ));
        }

        push_in_clause("l.service", &self.services, &mut conditions, &mut values);
        push_in_clause("l.env", &self.envs, &mut conditions, &mut values);
        push_in_clause("l.lane", &self.lanes, &mut conditions, &mut values);
        push_in_clause("l.level", &self.levels, &mut conditions, &mut values);
        push_in_clause("l.method", &self.methods, &mut conditions, &mut values);

        for path_filter in &self.paths {
            match path_filter {
                PathFilter::Exact(p) => {
                    values.push(Value::Text(p.clone()));
                    conditions.push(format!("l.path = ?{}", values.len()));
                }
                PathFilter::Prefix(prefix) => {
                    let escaped = escape_like_prefix(prefix);
                    values.push(Value::Text(format!("{escaped}%")));
                    conditions.push(format!("l.path LIKE ?{} ESCAPE '\\'", values.len()));
                }
            }
        }

        if let Some(trace_id) = &self.trace_id {
            values.push(Value::Text(trace_id.clone()));
            conditions.push(format!("l.trace_id = ?{}", values.len()));
        }
        if let Some(user_ref) = &self.user_ref {
            values.push(Value::Text(user_ref.clone()));
            conditions.push(format!("l.user_ref = ?{}", values.len()));
        }
        if let Some(fp) = &self.fingerprint {
            values.push(Value::Text(fp.clone()));
            conditions.push(format!("l.fingerprint = ?{}", values.len()));
        }

        for status in &self.status_filters {
            match status {
                StatusFilter::Eq(v) => {
                    values.push(Value::Integer(i64::from(*v)));
                    conditions.push(format!("l.status_code = ?{}", values.len()));
                }
                StatusFilter::Gt(v) => {
                    values.push(Value::Integer(i64::from(*v)));
                    conditions.push(format!("l.status_code > ?{}", values.len()));
                }
                StatusFilter::Gte(v) => {
                    values.push(Value::Integer(i64::from(*v)));
                    conditions.push(format!("l.status_code >= ?{}", values.len()));
                }
                StatusFilter::Lt(v) => {
                    values.push(Value::Integer(i64::from(*v)));
                    conditions.push(format!("l.status_code < ?{}", values.len()));
                }
                StatusFilter::Lte(v) => {
                    values.push(Value::Integer(i64::from(*v)));
                    conditions.push(format!("l.status_code <= ?{}", values.len()));
                }
                StatusFilter::Range(lo, hi) => {
                    values.push(Value::Integer(i64::from(*lo)));
                    let p_lo = values.len();
                    values.push(Value::Integer(i64::from(*hi)));
                    let p_hi = values.len();
                    conditions.push(format!("l.status_code BETWEEN ?{p_lo} AND ?{p_hi}"));
                }
            }
        }

        for lat in &self.latency_filters {
            match lat {
                LatencyFilter::Gt(v) => {
                    values.push(Value::Real(*v));
                    conditions.push(format!("l.latency_ms > ?{}", values.len()));
                }
                LatencyFilter::Gte(v) => {
                    values.push(Value::Real(*v));
                    conditions.push(format!("l.latency_ms >= ?{}", values.len()));
                }
                LatencyFilter::Lt(v) => {
                    values.push(Value::Real(*v));
                    conditions.push(format!("l.latency_ms < ?{}", values.len()));
                }
                LatencyFilter::Lte(v) => {
                    values.push(Value::Real(*v));
                    conditions.push(format!("l.latency_ms <= ?{}", values.len()));
                }
            }
        }

        for (json_path, expected) in &self.json_filters {
            if !is_valid_json_field_path(json_path) {
                continue;
            }
            values.push(Value::Text(format!("$.{json_path}")));
            let p_path = values.len();
            values.push(Value::Text(expected.clone()));
            let p_val = values.len();
            conditions.push(format!(
                "l.metadata_json IS NOT NULL AND CAST(json_extract(l.metadata_json, ?{p_path}) AS TEXT) = ?{p_val}"
            ));
        }

        (uses_fts, conditions.join(" AND "), values)
    }
}

pub fn parse_query(input: &str) -> QueryAst {
    let mut ast = QueryAst::default();
    let tokens = tokenize(input);

    for token in tokens {
        if token.quoted {
            if !token.value.is_empty() {
                ast.fts_terms.push(token.value);
            }
            continue;
        }

        if let Some((raw_key, raw_val)) = token.value.split_once(':') {
            let key = raw_key.to_ascii_lowercase();
            let val = raw_val.trim();
            if !val.is_empty() && apply_key_value(&mut ast, &key, val) {
                continue;
            }
        }

        if !token.value.is_empty() {
            ast.fts_terms.push(token.value);
        }
    }

    ast
}

fn apply_key_value(ast: &mut QueryAst, key: &str, val: &str) -> bool {
    match key {
        "service" | "svc" => {
            ast.services.push(val.to_string());
            true
        }
        "env" => {
            ast.envs.push(val.to_string());
            true
        }
        "lane" => {
            for part in val.split(',') {
                let item = part.trim();
                if !item.is_empty() {
                    ast.lanes.push(item.to_ascii_uppercase());
                }
            }
            true
        }
        "level" | "lvl" => {
            for part in val.split(',') {
                let item = part.trim();
                if !item.is_empty() {
                    ast.levels.push(item.to_ascii_uppercase());
                }
            }
            true
        }
        "method" => {
            ast.methods.push(val.to_ascii_uppercase());
            true
        }
        "path" => {
            if let Some(prefix) = val.strip_suffix('*') {
                ast.paths.push(PathFilter::Prefix(prefix.to_string()));
            } else {
                ast.paths.push(PathFilter::Exact(val.to_string()));
            }
            true
        }
        "trace_id" | "trace" => {
            ast.trace_id = Some(val.to_string());
            true
        }
        "user_ref" | "user" => {
            ast.user_ref = Some(val.to_string());
            true
        }
        "fingerprint" | "fp" => {
            ast.fingerprint = Some(val.to_string());
            true
        }
        "status" | "status_code" => match parse_status_filter(val) {
            Some(f) => {
                ast.status_filters.push(f);
                true
            }
            None => false,
        },
        "latency" | "latency_ms" => match parse_latency_filter(val) {
            Some(f) => {
                ast.latency_filters.push(f);
                true
            }
            None => false,
        },
        k if k.starts_with("meta.") => {
            let path = &k[5..];
            if is_valid_json_field_path(path) {
                ast.json_filters.push((path.to_string(), val.to_string()));
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn parse_status_filter(val: &str) -> Option<StatusFilter> {
    let lower = val.to_ascii_lowercase();
    if lower.len() == 3 && lower.ends_with("xx") {
        let digit = lower.chars().next()?.to_digit(10)?;
        if (1..=5).contains(&digit) {
            let lo = (digit as u16) * 100;
            return Some(StatusFilter::Range(lo, lo + 99));
        }
    }
    if let Some(rest) = lower.strip_prefix(">=") {
        return rest.parse::<u16>().ok().map(StatusFilter::Gte);
    }
    if let Some(rest) = lower.strip_prefix("<=") {
        return rest.parse::<u16>().ok().map(StatusFilter::Lte);
    }
    if let Some(rest) = lower.strip_prefix('>') {
        return rest.parse::<u16>().ok().map(StatusFilter::Gt);
    }
    if let Some(rest) = lower.strip_prefix('<') {
        return rest.parse::<u16>().ok().map(StatusFilter::Lt);
    }
    lower.parse::<u16>().ok().map(StatusFilter::Eq)
}

fn parse_latency_filter(val: &str) -> Option<LatencyFilter> {
    let lower = val.trim().to_ascii_lowercase();
    let parse_ms = |raw: &str| -> Option<f64> {
        if let Some(ms) = raw.strip_suffix("ms") {
            return ms.trim().parse::<f64>().ok();
        }
        if let Some(sec) = raw.strip_suffix('s') {
            return sec.trim().parse::<f64>().ok().map(|v| v * 1000.0);
        }
        raw.parse::<f64>().ok()
    };

    if let Some(rest) = lower.strip_prefix(">=") {
        return parse_ms(rest).map(LatencyFilter::Gte);
    }
    if let Some(rest) = lower.strip_prefix("<=") {
        return parse_ms(rest).map(LatencyFilter::Lte);
    }
    if let Some(rest) = lower.strip_prefix('>') {
        return parse_ms(rest).map(LatencyFilter::Gt);
    }
    if let Some(rest) = lower.strip_prefix('<') {
        return parse_ms(rest).map(LatencyFilter::Lt);
    }
    parse_ms(&lower).map(LatencyFilter::Gte)
}

struct RawToken {
    value: String,
    quoted: bool,
}

fn tokenize(input: &str) -> Vec<RawToken> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut buf = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        buf.push(next);
                    }
                } else {
                    buf.push(c);
                }
            }
            tokens.push(RawToken {
                value: buf.trim().to_string(),
                quoted: true,
            });
            continue;
        }

        let mut buf = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            buf.push(c);
            chars.next();
        }
        tokens.push(RawToken {
            value: buf,
            quoted: false,
        });
    }

    tokens
}

fn push_in_clause(
    column: &str,
    items: &[String],
    conditions: &mut Vec<String>,
    values: &mut Vec<Value>,
) {
    if items.is_empty() {
        return;
    }
    if items.len() == 1 {
        values.push(Value::Text(items[0].clone()));
        conditions.push(format!("{column} = ?{}", values.len()));
        return;
    }
    let mut placeholders = Vec::with_capacity(items.len());
    for item in items {
        values.push(Value::Text(item.clone()));
        placeholders.push(format!("?{}", values.len()));
    }
    conditions.push(format!("{column} IN ({})", placeholders.join(", ")));
}

// Wrap every FTS5 term in double quotes so reserved operators (NOT, NEAR, :, -, *) match literally.
fn quote_fts_term(raw: &str) -> String {
    let escaped = raw.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn escape_like_prefix(prefix: &str) -> String {
    prefix
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

pub fn is_valid_json_field_path(path: &str) -> bool {
    !path.is_empty() && json_field_regex().is_match(path)
}

fn json_field_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_.]+$").expect("valid json field regex"))
}

pub fn encode_cursor(ts_ms: i64, id: i64) -> String {
    let raw = format!("{ts_ms}:{id}");
    URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

pub fn decode_cursor(encoded: &str) -> Option<(i64, i64)> {
    let bytes = URL_SAFE_NO_PAD.decode(encoded.trim()).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (ts_s, id_s) = text.split_once(':')?;
    let ts_ms = ts_s.parse::<i64>().ok()?;
    let id = id_s.parse::<i64>().ok()?;
    Some((ts_ms, id))
}
