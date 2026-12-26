pub mod diff;
pub mod reader;
pub mod writer;

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};

use crate::config::PulseConfig;
use crate::model::DeployMarker;

pub use diff::{diff_databases, BugDelta, DiffReport, LatencyRegression};
pub use reader::{
    AnomalyRow, BugIncidentRow, DbReader, LogRow, MetricBucketRow, MetricsOverview, PaginatedLogs,
    SecretLeakRow, SecurityEventRow, SummaryStats,
};
pub use writer::{write_batch, AlertDeliveryRecord, AsyncWriterHandle, BatchStats, WriterError};

pub fn daily_db_path(data_dir: &Path, ts_ms: i64) -> PathBuf {
    let dt = DateTime::<Utc>::from_timestamp_millis(ts_ms).unwrap_or_else(Utc::now);
    let date_str = dt.format("%Y-%m-%d").to_string();
    data_dir.join(format!("pulselog_{date_str}.db"))
}

pub fn open_writer_conn(path: &Path, config: &PulseConfig) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    let conn = Connection::open(path)?;
    apply_writer_pragmas(&conn, config)?;
    migrate(&conn)?;
    Ok(conn)
}

pub fn open_reader_conn(path: &Path, config: &PulseConfig) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    apply_reader_pragmas(&conn, config)?;
    Ok(conn)
}

pub fn apply_writer_pragmas(conn: &Connection, config: &PulseConfig) -> rusqlite::Result<()> {
    let cache_pragma = format!("PRAGMA cache_size = -{};", config.writer_cache_kb.max(512));
    conn.execute_batch(&format!(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA temp_store = FILE;
        {cache_pragma}
        PRAGMA mmap_size = 0;
        PRAGMA foreign_keys = ON;
        "
    ))?;
    Ok(())
}

pub fn apply_reader_pragmas(conn: &Connection, config: &PulseConfig) -> rusqlite::Result<()> {
    let cache_pragma = format!("PRAGMA cache_size = -{};", config.reader_cache_kb.max(512));
    conn.execute_batch(&format!(
        "
        PRAGMA query_only = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA temp_store = FILE;
        {cache_pragma}
        PRAGMA mmap_size = 0;
        "
    ))?;
    Ok(())
}

pub fn shrink_memory(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA shrink_memory;")?;
    Ok(())
}

pub fn record_deploy(conn: &Connection, marker: &DeployMarker) -> rusqlite::Result<()> {
    conn.execute(
        "
        INSERT INTO deploys (service, version, ts_ms, notes)
        VALUES (?1, ?2, ?3, ?4)
        ",
        rusqlite::params![marker.service, marker.version, marker.ts_ms, marker.notes],
    )?;
    Ok(())
}

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS logs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms           INTEGER NOT NULL,
            service         TEXT    NOT NULL,
            env             TEXT    NOT NULL DEFAULT 'prod',
            lane            TEXT    NOT NULL,
            level           TEXT    NOT NULL,
            method          TEXT,
            path            TEXT,
            status_code     INTEGER,
            latency_ms      REAL,
            trace_id        TEXT,
            user_ref        TEXT,
            ip_hash         TEXT,
            fingerprint     TEXT    NOT NULL,
            repeat_count    INTEGER NOT NULL DEFAULT 1,
            message         TEXT    NOT NULL,
            stacktrace      TEXT,
            metadata_json   TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_logs_ts_id    ON logs(ts_ms DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_svc_ts   ON logs(service, ts_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_lane_ts  ON logs(lane, ts_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_lvl_ts   ON logs(level, ts_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_status   ON logs(status_code, ts_ms DESC) WHERE status_code >= 400;
        CREATE INDEX IF NOT EXISTS idx_logs_trace    ON logs(trace_id) WHERE trace_id IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_logs_fp       ON logs(fingerprint);

        CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(
            message,
            path,
            service,
            content='logs',
            content_rowid='id',
            tokenize='unicode61 remove_diacritics 2'
        );

        CREATE TRIGGER IF NOT EXISTS logs_ai AFTER INSERT ON logs BEGIN
            INSERT INTO logs_fts(rowid, message, path, service)
            VALUES (new.id, new.message, COALESCE(new.path, ''), new.service);
        END;

        CREATE TRIGGER IF NOT EXISTS logs_ad AFTER DELETE ON logs BEGIN
            INSERT INTO logs_fts(logs_fts, rowid, message, path, service)
            VALUES ('delete', old.id, old.message, COALESCE(old.path, ''), old.service);
        END;

        CREATE TABLE IF NOT EXISTS bug_incidents (
            fingerprint          TEXT    PRIMARY KEY,
            service              TEXT    NOT NULL,
            level                TEXT    NOT NULL,
            sample_pattern       TEXT    NOT NULL,
            sample_message       TEXT    NOT NULL,
            sample_stacktrace    TEXT,
            blackbox_json        TEXT,
            occurrences          INTEGER NOT NULL DEFAULT 1,
            first_seen_ms        INTEGER NOT NULL,
            last_seen_ms         INTEGER NOT NULL,
            first_deploy_version TEXT,
            status               TEXT    NOT NULL DEFAULT 'open'
        );

        CREATE INDEX IF NOT EXISTS idx_bugs_last_seen ON bug_incidents(last_seen_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_bugs_service   ON bug_incidents(service, last_seen_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_bugs_top       ON bug_incidents(occurrences DESC, last_seen_ms DESC);

        CREATE TABLE IF NOT EXISTS security_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket_ms       INTEGER NOT NULL,
            service         TEXT    NOT NULL,
            attack_type     TEXT    NOT NULL,
            severity        TEXT    NOT NULL,
            ip_hash         TEXT    NOT NULL DEFAULT '',
            path            TEXT,
            sample_message  TEXT    NOT NULL,
            occurrences     INTEGER NOT NULL DEFAULT 1,
            first_seen_ms   INTEGER NOT NULL,
            last_seen_ms    INTEGER NOT NULL,
            UNIQUE(bucket_ms, service, attack_type, ip_hash)
        );

        CREATE INDEX IF NOT EXISTS idx_sec_last_seen ON security_events(last_seen_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_sec_top       ON security_events(occurrences DESC, last_seen_ms DESC);

        CREATE TABLE IF NOT EXISTS secret_leaks (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            service         TEXT    NOT NULL,
            path            TEXT    NOT NULL DEFAULT '',
            secret_kind     TEXT    NOT NULL,
            redacted_sample TEXT    NOT NULL,
            occurrences     INTEGER NOT NULL DEFAULT 1,
            first_seen_ms   INTEGER NOT NULL,
            last_seen_ms    INTEGER NOT NULL,
            UNIQUE(service, path, secret_kind)
        );

        CREATE INDEX IF NOT EXISTS idx_leaks_top ON secret_leaks(occurrences DESC, last_seen_ms DESC);

        CREATE TABLE IF NOT EXISTS anomalies (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms           INTEGER NOT NULL,
            service         TEXT    NOT NULL,
            anomaly_kind    TEXT    NOT NULL,
            severity        TEXT    NOT NULL,
            score           REAL    NOT NULL,
            reason          TEXT    NOT NULL,
            path            TEXT,
            sample_message  TEXT    NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_anom_ts ON anomalies(ts_ms DESC);

        CREATE TABLE IF NOT EXISTS metrics_1m (
            bucket_ms       INTEGER NOT NULL,
            service         TEXT    NOT NULL,
            total_events    INTEGER NOT NULL DEFAULT 0,
            noise_events    INTEGER NOT NULL DEFAULT 0,
            error_events    INTEGER NOT NULL DEFAULT 0,
            security_events INTEGER NOT NULL DEFAULT 0,
            anomaly_events  INTEGER NOT NULL DEFAULT 0,
            lat_b50         INTEGER NOT NULL DEFAULT 0,
            lat_b150        INTEGER NOT NULL DEFAULT 0,
            lat_b500        INTEGER NOT NULL DEFAULT 0,
            lat_b1500       INTEGER NOT NULL DEFAULT 0,
            lat_binf        INTEGER NOT NULL DEFAULT 0,
            lat_sum_ms      REAL    NOT NULL DEFAULT 0.0,
            lat_count       INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (bucket_ms, service)
        );

        CREATE TABLE IF NOT EXISTS deploys (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            service     TEXT    NOT NULL,
            version     TEXT    NOT NULL,
            ts_ms       INTEGER NOT NULL,
            notes       TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_deploys_svc_ts ON deploys(service, ts_ms DESC);

        CREATE TABLE IF NOT EXISTS api_keys (
            id            TEXT    PRIMARY KEY,
            name          TEXT    NOT NULL,
            key_prefix    TEXT    NOT NULL,
            key_hash      TEXT    NOT NULL UNIQUE,
            scopes        TEXT    NOT NULL,
            created_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );

        CREATE TABLE IF NOT EXISTS alert_rules (
            id             TEXT    PRIMARY KEY,
            name           TEXT    NOT NULL,
            service        TEXT,
            condition_type TEXT    NOT NULL,
            threshold      REAL    NOT NULL,
            window_sec     INTEGER NOT NULL DEFAULT 60,
            cooldown_sec   INTEGER NOT NULL DEFAULT 300,
            webhook_url    TEXT    NOT NULL,
            enabled        INTEGER NOT NULL DEFAULT 1,
            last_fired_ms  INTEGER
        );

        CREATE TABLE IF NOT EXISTS alert_history (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id      TEXT    NOT NULL,
            ts_ms        INTEGER NOT NULL,
            severity     TEXT    NOT NULL,
            summary      TEXT    NOT NULL,
            payload_json TEXT    NOT NULL,
            delivered    INTEGER NOT NULL DEFAULT 0,
            error_msg    TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_alert_hist_ts ON alert_history(ts_ms DESC);
        ",
    )?;
    Ok(())
}
