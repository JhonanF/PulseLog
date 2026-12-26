export type TimeWindow = "15m" | "1h" | "24h" | "7d";
export type ExportFormat = "ndjson" | "csv" | "zip";
export type BugStatus = "open" | "resolved" | "muted";
export type ApiScope = "ingest" | "read" | "admin";
export type AlertConditionType =
  | "error_rate"
  | "error_count"
  | "status_count"
  | "latency_p95"
  | "security_count"
  | "secret_leak";

export interface HealthResponse {
  status: string;
  uptime_sec: number;
  db_size_bytes: number;
  quick_check_ok: boolean;
}

export interface LogRow {
  id: number;
  ts_ms: number;
  service: string;
  env: string;
  lane: string;
  level: string;
  method: string | null;
  path: string | null;
  status_code: number | null;
  latency_ms: number | null;
  trace_id: string | null;
  fingerprint: string;
  message: string;
  stacktrace: string | null;
  metadata_json: string | null;
}

export interface PaginatedLogs {
  items: LogRow[];
  next_cursor: string | null;
}

export interface BlackboxEntry {
  ts_ms: number;
  level: string;
  path: string | null;
  status_code: number | null;
  message: string;
}

export interface BugIncidentRow {
  fingerprint: string;
  service: string;
  level: string;
  sample_pattern: string;
  sample_message: string;
  sample_stacktrace: string | null;
  blackbox_json: string | null;
  occurrences: number;
  first_seen_ms: number;
  last_seen_ms: number;
  first_deploy_version: string | null;
  status: BugStatus;
}

export interface SecurityEventRow {
  service: string;
  attack_type: string;
  severity: string;
  ip_hash: string;
  path: string | null;
  sample_message: string;
  occurrences: number;
  first_seen_ms: number;
  last_seen_ms: number;
}

export interface SecretLeakRow {
  service: string;
  path: string;
  secret_kind: string;
  redacted_sample: string;
  occurrences: number;
  first_seen_ms: number;
  last_seen_ms: number;
}

export interface AnomalyRow {
  ts_ms: number;
  service: string;
  anomaly_kind: string;
  severity: string;
  score: number;
  reason: string;
  path: string | null;
  sample_message: string;
}

export interface MetricBucketRow {
  bucket_ms: number;
  total_events: number;
  noise_events: number;
  error_events: number;
  security_events: number;
  anomaly_events: number;
  avg_latency_ms: number;
}

export interface MetricsOverview {
  window_ms: number;
  total_events: number;
  noise_events: number;
  error_events: number;
  security_events: number;
  anomaly_events: number;
  error_rate_pct: number;
  approx_p50_ms: number;
  approx_p95_ms: number;
  approx_p99_ms: number;
  open_bugs: number;
  secret_leaks: number;
  buckets: MetricBucketRow[];
}

export interface DailyDigest {
  window_hours: number;
  total_events: number;
  noise_events: number;
  noise_pct: number;
  error_events: number;
  open_bugs: number;
  security_events: number;
  secret_leaks: number;
  anomalies: number;
  approx_p95_ms: number;
  top_bug: string | null;
  summary_text: string;
}

export interface AlertRuleRow {
  id: string;
  name: string;
  service: string | null;
  condition_type: AlertConditionType;
  threshold: number;
  window_sec: number;
  cooldown_sec: number;
  webhook_url: string;
  enabled: boolean;
  last_fired_ms: number | null;
}

export interface CreateAlertRuleInput {
  name: string;
  service?: string;
  condition_type: AlertConditionType;
  threshold: number;
  window_sec: number;
  cooldown_sec: number;
  webhook_url: string;
}

export interface TestAlertResponse {
  delivered: boolean;
  error: string | null;
}

export interface AlertHistoryRow {
  id: number;
  rule_id: string;
  ts_ms: number;
  severity: string;
  summary: string;
  payload_json: string;
  delivered: boolean;
  error_msg: string | null;
}

export interface ApiKeyRecord {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string;
  created_at_ms: number;
  revoked_at_ms: number | null;
}

export interface CreatedApiKey {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string;
  created_at_ms: number;
  raw_key: string;
}

export interface LiveLogEvent {
  ts_ms: number;
  service: string;
  env: string;
  lane: string;
  level: string;
  method: string | null;
  path: string | null;
  status_code: number | null;
  latency_ms: number | null;
  trace_id: string | null;
  fingerprint: string;
  message: string;
  has_leak: boolean;
  attack_type: string | null;
  anomaly_kind: string | null;
}

export interface ErrorPayload {
  error?: string;
}
