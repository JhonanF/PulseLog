use std::collections::{HashSet, VecDeque};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use tokio::fs::File;
use tokio::io::{self, AsyncBufReadExt, AsyncSeekExt, BufReader};

use crate::config::PulseConfig;
use crate::db::{daily_db_path, AsyncWriterHandle};
use crate::model::{Lane, Severity, TriagedEvent};
use crate::triage::TriageEngine;
use crate::xray::{MultilineAssembler, XRayEngine};

const MAX_SEEN_BUGS: usize = 20_000;

struct BoundedBugSet {
    set: HashSet<u64>,
    order: VecDeque<u64>,
    cap: usize,
}

impl BoundedBugSet {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, fp: u64) -> bool {
        if self.set.contains(&fp) {
            return false;
        }
        while self.set.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.set.insert(fp);
        self.order.push_back(fp);
        true
    }
}

pub async fn run_watch(
    file_path: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    service: String,
    env: String,
    config: PulseConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let now_ms = Utc::now().timestamp_millis();
    let db_path = explicit_db.unwrap_or_else(|| daily_db_path(&config.data_dir, now_ms));

    let writer = AsyncWriterHandle::spawn(db_path.clone(), config.clone())?;
    let xray = XRayEngine::new(config.ip_salt.clone());
    let mut triage = TriageEngine::new(config.noise_paths.clone());
    let mut assembler = MultilineAssembler::new();
    let mut seen_bugs = BoundedBugSet::new(MAX_SEEN_BUGS);

    println!(
        "PulseLog watching {} -> {} (Ctrl+C to stop)",
        file_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "stdin".to_string()),
        db_path.display()
    );

    match file_path {
        None => {
            watch_stdin(
                &writer,
                &xray,
                &mut triage,
                &mut assembler,
                &mut seen_bugs,
                &service,
                &env,
            )
            .await?;
        }
        Some(path) => {
            watch_file(
                &path,
                &writer,
                &xray,
                &mut triage,
                &mut assembler,
                &mut seen_bugs,
                &service,
                &env,
            )
            .await?;
        }
    }

    if let Some((head, stack)) = assembler.flush() {
        let ts = Utc::now().timestamp_millis();
        let (parsed, leaks) = xray.inspect(&head, stack, &service, &env, ts);
        let triaged = triage.triage(parsed, leaks);
        emit_bat_signal(&triaged, &mut seen_bugs);
        let _ = writer.send(triaged).await;
    }

    let totals = writer.shutdown().await?;
    println!(
        "\nPulseLog stopped cleanly. processed={} stored={} noise={} bugs={} security={} leaks={} anomalies={}",
        totals.processed,
        totals.stored_logs,
        totals.noise_events,
        totals.bugs,
        totals.security_events,
        totals.secret_leaks,
        totals.anomalies
    );

    Ok(())
}

async fn watch_stdin(
    writer: &AsyncWriterHandle,
    xray: &XRayEngine,
    triage: &mut TriageEngine,
    assembler: &mut MultilineAssembler,
    seen_bugs: &mut BoundedBugSet,
    service: &str,
    env: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let mut lines = BufReader::new(stdin).lines();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            next = lines.next_line() => {
                match next? {
                    Some(line) => {
                        if let Some((head, stack)) = assembler.push_line(&line) {
                            let ts = Utc::now().timestamp_millis();
                            let (parsed, leaks) = xray.inspect(&head, stack, service, env, ts);
                            let triaged = triage.triage(parsed, leaks);
                            emit_bat_signal(&triaged, seen_bugs);
                            writer.send(triaged).await?;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn watch_file(
    path: &Path,
    writer: &AsyncWriterHandle,
    xray: &XRayEngine,
    triage: &mut TriageEngine,
    assembler: &mut MultilineAssembler,
    seen_bugs: &mut BoundedBugSet,
    service: &str,
    env: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = File::open(path).await?;
    let mut offset = file.metadata().await?.len();
    file.seek(SeekFrom::Start(offset)).await?;
    let mut reader = BufReader::new(file);
    let mut line_buf = String::new();
    let mut interval = tokio::time::interval(Duration::from_millis(100));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = interval.tick() => {
                // Handle log rotation or truncation
                if let Ok(meta) = tokio::fs::metadata(path).await {
                    if meta.len() < offset {
                        file = File::open(path).await?;
                        offset = 0;
                        reader = BufReader::new(file);
                    }
                }

                loop {
                    line_buf.clear();
                    let read_bytes = reader.read_line(&mut line_buf).await?;
                    if read_bytes == 0 {
                        break;
                    }
                    offset += read_bytes as u64;
                    if let Some((head, stack)) = assembler.push_line(&line_buf) {
                        let ts = Utc::now().timestamp_millis();
                        let (parsed, leaks) = xray.inspect(&head, stack, service, env, ts);
                        let triaged = triage.triage(parsed, leaks);
                        emit_bat_signal(&triaged, seen_bugs);
                        writer.send(triaged).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn emit_bat_signal(triaged: &TriagedEvent, seen_bugs: &mut BoundedBugSet) {
    // Bat-Signal anti-fatigue rule: alert immediately only on actionable HIGH/CRITICAL findings
    for leak in &triaged.leaks {
        println!(
            "[CRITICAL][SECRET_LEAK] {} leaked {} on '{}': {}",
            leak.service, leak.secret_kind, leak.path, leak.redacted_sample
        );
    }

    if let Some(sec) = &triaged.security {
        if sec.severity >= Severity::High {
            println!(
                "[{}][SECURITY:{}] {} ip_hash={} path={} -> {}",
                sec.severity.as_str(),
                sec.attack_type,
                sec.service,
                sec.ip_hash,
                sec.path.as_deref().unwrap_or("-"),
                sec.sample_message
            );
        }
    }

    if triaged.lane == Lane::Bugs && seen_bugs.insert(triaged.event.fingerprint_u64) {
        println!(
            "[HIGH][NEW_BUG] {} ({}): {}",
            triaged.event.service, triaged.event.fingerprint, triaged.event.message
        );
    }

    if let Some(anom) = &triaged.anomaly {
        if anom.severity >= Severity::High {
            println!(
                "[{}][ANOMALY:{}] {}: {}",
                anom.severity.as_str(),
                anom.anomaly_kind,
                anom.service,
                anom.reason
            );
        }
    }
}
