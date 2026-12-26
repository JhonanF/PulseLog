use std::path::Path;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BugDelta {
    pub fingerprint: String,
    pub service: String,
    pub sample_message: String,
    pub old_occurrences: i64,
    pub new_occurrences: i64,
    pub deploy_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyRegression {
    pub service: String,
    pub old_avg_ms: f64,
    pub new_avg_ms: f64,
    pub delta_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub new_bugs: Vec<BugDelta>,
    pub resolved_bugs: Vec<BugDelta>,
    pub worsened_bugs: Vec<BugDelta>,
    pub security_old: i64,
    pub security_new: i64,
    pub security_delta: i64,
    pub leaks_old: i64,
    pub leaks_new: i64,
    pub leaks_delta: i64,
    pub latency_regressions: Vec<LatencyRegression>,
}

pub fn diff_databases(old_db: &Path, new_db: &Path) -> rusqlite::Result<DiffReport> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA temp_store = FILE; PRAGMA cache_size = -2000;")?;

    let old_path = old_db.to_string_lossy().to_string();
    let new_path = new_db.to_string_lossy().to_string();

    conn.execute("ATTACH DATABASE ?1 AS old_db", params![old_path])?;
    conn.execute("ATTACH DATABASE ?1 AS new_db", params![new_path])?;

    let new_bugs = query_bugs(
        &conn,
        "
        SELECT n.fingerprint, n.service, n.sample_message, 0, n.occurrences, n.first_deploy_version
        FROM new_db.bug_incidents n
        LEFT JOIN old_db.bug_incidents o ON o.fingerprint = n.fingerprint
        WHERE o.fingerprint IS NULL
        ORDER BY n.occurrences DESC
        ",
    )?;

    let resolved_bugs = query_bugs(
        &conn,
        "
        SELECT o.fingerprint, o.service, o.sample_message, o.occurrences, 0, o.first_deploy_version
        FROM old_db.bug_incidents o
        LEFT JOIN new_db.bug_incidents n ON n.fingerprint = o.fingerprint
        WHERE n.fingerprint IS NULL
        ORDER BY o.occurrences DESC
        ",
    )?;

    let worsened_bugs = query_bugs(
        &conn,
        "
        SELECT n.fingerprint, n.service, n.sample_message, o.occurrences, n.occurrences, n.first_deploy_version
        FROM new_db.bug_incidents n
        JOIN old_db.bug_incidents o ON o.fingerprint = n.fingerprint
        WHERE o.occurrences > 0 AND (n.occurrences * 100) > (o.occurrences * 150)
        ORDER BY (n.occurrences - o.occurrences) DESC
        ",
    )?;

    let security_old: i64 = conn.query_row(
        "SELECT COALESCE(SUM(occurrences), 0) FROM old_db.security_events",
        [],
        |row| row.get(0),
    )?;
    let security_new: i64 = conn.query_row(
        "SELECT COALESCE(SUM(occurrences), 0) FROM new_db.security_events",
        [],
        |row| row.get(0),
    )?;

    let leaks_old: i64 = conn.query_row(
        "SELECT COALESCE(SUM(occurrences), 0) FROM old_db.secret_leaks",
        [],
        |row| row.get(0),
    )?;
    let leaks_new: i64 = conn.query_row(
        "SELECT COALESCE(SUM(occurrences), 0) FROM new_db.secret_leaks",
        [],
        |row| row.get(0),
    )?;

    let mut lat_stmt = conn.prepare(
        "
        WITH old_lat AS (
            SELECT service, SUM(lat_sum_ms) AS sum_ms, SUM(lat_count) AS cnt
            FROM old_db.metrics_1m
            GROUP BY service
        ),
        new_lat AS (
            SELECT service, SUM(lat_sum_ms) AS sum_ms, SUM(lat_count) AS cnt
            FROM new_db.metrics_1m
            GROUP BY service
        )
        SELECT
            n.service,
            o.sum_ms / o.cnt AS old_avg,
            n.sum_ms / n.cnt AS new_avg
        FROM new_lat n
        JOIN old_lat o ON o.service = n.service
        WHERE o.cnt > 0 AND n.cnt > 0
          AND (n.sum_ms / n.cnt) > (o.sum_ms / o.cnt) * 1.25
        ORDER BY ((n.sum_ms / n.cnt) - (o.sum_ms / o.cnt)) DESC
        ",
    )?;

    let latency_regressions = lat_stmt
        .query_map([], |row| {
            let service: String = row.get(0)?;
            let old_avg_ms: f64 = row.get(1)?;
            let new_avg_ms: f64 = row.get(2)?;
            let delta_pct = if old_avg_ms > 0.0 {
                ((new_avg_ms - old_avg_ms) / old_avg_ms) * 100.0
            } else {
                0.0
            };
            Ok(LatencyRegression {
                service,
                old_avg_ms,
                new_avg_ms,
                delta_pct,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(DiffReport {
        new_bugs,
        resolved_bugs,
        worsened_bugs,
        security_old,
        security_new,
        security_delta: security_new - security_old,
        leaks_old,
        leaks_new,
        leaks_delta: leaks_new - leaks_old,
        latency_regressions,
    })
}

fn query_bugs(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<BugDelta>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        Ok(BugDelta {
            fingerprint: row.get(0)?,
            service: row.get(1)?,
            sample_message: row.get(2)?,
            old_occurrences: row.get(3)?,
            new_occurrences: row.get(4)?,
            deploy_version: row.get(5)?,
        })
    })?;
    rows.collect()
}
