use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::config::PulseConfig;
use crate::db::{daily_db_path, open_writer_conn, shrink_memory, write_batch, DbReader};
use crate::triage::TriageEngine;
use crate::xray::{MultilineAssembler, XRayEngine};

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub db_path: PathBuf,
    pub total_lines: usize,
    pub total_events: i64,
    pub stored_logs: i64,
    pub noise_events: i64,
    pub bug_incidents: i64,
    pub security_events: i64,
    pub secret_leaks: i64,
    pub anomalies: i64,
    pub db_size_bytes: u64,
}

pub fn run_scan_file(
    file_path: &Path,
    explicit_db: Option<PathBuf>,
    service: &str,
    env: &str,
    config: &PulseConfig,
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let now_ms = Utc::now().timestamp_millis();
    let db_path = explicit_db.unwrap_or_else(|| daily_db_path(&config.data_dir, now_ms));

    let file = File::open(file_path)?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    let mut conn = open_writer_conn(&db_path, config)?;

    let xray = XRayEngine::new(config.ip_salt.clone());
    let mut triage = TriageEngine::new(config.noise_paths.clone());
    let mut assembler = MultilineAssembler::new();
    let mut batch = Vec::with_capacity(config.batch_size.min(512));
    let mut total_lines = 0usize;

    for line_res in reader.lines() {
        let line = line_res?;
        total_lines += 1;

        if let Some((head, stack)) = assembler.push_line(&line) {
            let (parsed, leaks) = xray.inspect(&head, stack, service, env, now_ms);
            let triaged = triage.triage(parsed, leaks);
            batch.push(triaged);

            if batch.len() >= config.batch_size {
                write_batch(&mut conn, &batch)?;
                batch.clear();
            }
        }
    }

    if let Some((head, stack)) = assembler.flush() {
        let (parsed, leaks) = xray.inspect(&head, stack, service, env, now_ms);
        let triaged = triage.triage(parsed, leaks);
        batch.push(triaged);
    }

    if !batch.is_empty() {
        write_batch(&mut conn, &batch)?;
        batch.clear();
    }

    shrink_memory(&conn)?;
    drop(conn);

    let db_size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let db_reader = DbReader::open(&db_path, config)?;
    let stats = db_reader.get_summary_stats()?;

    Ok(ScanReport {
        db_path,
        total_lines,
        total_events: stats.total_events,
        stored_logs: stats.stored_logs,
        noise_events: stats.noise_events,
        bug_incidents: stats.bug_incidents,
        security_events: stats.security_events,
        secret_leaks: stats.secret_leaks,
        anomalies: stats.anomalies,
        db_size_bytes,
    })
}

pub fn print_scan_summary(report: &ScanReport, config: &PulseConfig) -> io::Result<()> {
    let noise_pct = if report.total_events > 0 {
        (report.noise_events as f64 / report.total_events as f64) * 100.0
    } else {
        0.0
    };
    let db_kb = report.db_size_bytes as f64 / 1024.0;

    println!("=== PulseLog X-Ray Scan Complete ===");
    println!("DB File        : {}", report.db_path.display());
    println!("DB Size        : {db_kb:.1} KB");
    println!("Lines Read     : {}", report.total_lines);
    println!(
        "Events Triaged : {} (stored: {}, noise filtered: {} / {noise_pct:.1}%)",
        report.total_events, report.stored_logs, report.noise_events
    );
    println!(
        "Findings       : bugs={} | security={} | secret_leaks={} | anomalies={}",
        report.bug_incidents, report.security_events, report.secret_leaks, report.anomalies
    );

    if let Ok(reader) = DbReader::open(&report.db_path, config) {
        if let Ok(leaks) = reader.list_secret_leaks(5) {
            if !leaks.is_empty() {
                println!("\n[SECRET LEAK RADAR]");
                for leak in leaks {
                    println!(
                        "  - {} ({}) path='{}' x{} -> {}",
                        leak.secret_kind,
                        leak.service,
                        leak.path,
                        leak.occurrences,
                        leak.redacted_sample
                    );
                }
            }
        }
        if let Ok(bugs) = reader.list_bug_incidents(5) {
            if !bugs.is_empty() {
                println!("\n[TOP BUG INCIDENTS]");
                for bug in bugs {
                    let deploy_tag = bug
                        .first_deploy_version
                        .as_deref()
                        .map(|v| format!(" [NEW IN {v}]"))
                        .unwrap_or_default();
                    println!(
                        "  - [{}]{deploy_tag} {} x{} ({}): {}",
                        bug.level,
                        bug.service,
                        bug.occurrences,
                        bug.fingerprint,
                        bug.sample_message
                    );
                }
            }
        }
        if let Ok(sec) = reader.list_security_events(5) {
            if !sec.is_empty() {
                println!("\n[SECURITY EVENTS]");
                for item in sec {
                    println!(
                        "  - [{}] {} ({}) ip_hash={} x{} path={}",
                        item.severity,
                        item.attack_type,
                        item.service,
                        item.ip_hash,
                        item.occurrences,
                        item.path.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        if let Ok(anoms) = reader.list_anomalies(5) {
            if !anoms.is_empty() {
                println!("\n[ANOMALIES]");
                for item in anoms {
                    println!(
                        "  - [{}] {} ({}): {}",
                        item.severity, item.anomaly_kind, item.service, item.reason
                    );
                }
            }
        }
    }

    Ok(())
}
