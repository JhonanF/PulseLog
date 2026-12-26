use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Lane {
    Noise,
    Traffic,
    Bugs,
    Security,
    Anomalies,
}

impl Lane {
    pub fn as_str(&self) -> &'static str {
        match self {
            Lane::Noise => "NOISE",
            Lane::Traffic => "TRAFFIC",
            Lane::Bugs => "BUGS",
            Lane::Security => "SECURITY",
            Lane::Anomalies => "ANOMALIES",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "NOISE" => Lane::Noise,
            "BUGS" => Lane::Bugs,
            "SECURITY" => Lane::Security,
            "ANOMALIES" => Lane::Anomalies,
            _ => Lane::Traffic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Fatal => "FATAL",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "TRACE" | "DEBUG" | "DBG" => Some(LogLevel::Debug),
            "INFO" | "INF" | "NOTICE" | "LOG" => Some(LogLevel::Info),
            "WARN" | "WARNING" | "WRN" => Some(LogLevel::Warn),
            "ERROR" | "ERR" | "SEVERE" => Some(LogLevel::Error),
            "FATAL" | "CRIT" | "CRITICAL" | "PANIC" | "EMERG" => Some(LogLevel::Fatal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MEDIUM" => Severity::Medium,
            _ => Severity::Low,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedEvent {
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
    pub ip_hash: Option<String>,
    #[serde(skip)]
    pub raw_ip_for_runtime_hash: Option<String>,
    pub fingerprint: String,
    pub pattern: String,
    pub fingerprint_u64: u64,
    pub message: String,
    pub stacktrace: Option<String>,
    pub metadata_json: Option<String>,
    pub malformed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretLeakFinding {
    pub service: String,
    pub path: String,
    pub secret_kind: String,
    pub redacted_sample: String,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub ts_ms: i64,
    pub service: String,
    pub attack_type: String,
    pub severity: Severity,
    pub ip_hash: String,
    pub path: Option<String>,
    pub sample_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyFinding {
    pub ts_ms: i64,
    pub service: String,
    pub anomaly_kind: String,
    pub severity: Severity,
    pub score: f64,
    pub reason: String,
    pub path: Option<String>,
    pub sample_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlackboxEntry {
    pub ts_ms: i64,
    pub level: LogLevel,
    pub path: Option<String>,
    pub status_code: Option<u16>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriagedEvent {
    pub event: ParsedEvent,
    pub lane: Lane,
    pub repeat_count: u32,
    pub leaks: Vec<SecretLeakFinding>,
    pub security: Option<SecurityFinding>,
    pub anomaly: Option<AnomalyFinding>,
    pub blackbox_context: Option<Vec<BlackboxEntry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployMarker {
    pub service: String,
    pub version: String,
    pub ts_ms: i64,
    pub notes: Option<String>,
}
