use std::collections::{HashSet, VecDeque};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use tokio::fs::File;
use tokio::io::{self, AsyncBufReadExt, AsyncSeekExt, BufReader};

use crate::config::PulseConfig;
use crate::db::{daily_db_path, AsyncWriterHandle, BatchStats, WriterError};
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

struct WatchPipeline {
    writer: AsyncWriterHandle,
    xray: XRayEngine,
    triage: TriageEngine,
    assembler: MultilineAssembler,
    seen_bugs: BoundedBugSet,
    service: String,
    env: String,
}

impl WatchPipeline {
    fn new(writer: AsyncWriterHandle, service: String, env: String, config: &PulseConfig) -> Self {
        Self {
            writer,
            xray: XRayEngine::new(config.ip_salt.clone()),
            triage: TriageEngine::new(config.noise_paths.clone()),
            assembler: MultilineAssembler::new(),
            seen_bugs: BoundedBugSet::new(MAX_SEEN_BUGS),
            service,
            env,
        }
    }

    async fn process_line(&mut self, line: &str) -> Result<(), WriterError> {
        if let Some((head, stack)) = self.assembler.push_line(line) {
            let ts = Utc::now().timestamp_millis();
            let (parsed, leaks) = self
                .xray
                .inspect(&head, stack, &self.service, &self.env, ts);
            let triaged = self.triage.triage(parsed, leaks);
            emit_alert(&triaged, &mut self.seen_bugs);
            self.writer.send(triaged).await?;
        }
        Ok(())
    }

    async fn finish(mut self) -> Result<BatchStats, WriterError> {
        if let Some((head, stack)) = self.assembler.flush() {
            let ts = Utc::now().timestamp_millis();
            let (parsed, leaks) = self
                .xray
                .inspect(&head, stack, &self.service, &self.env, ts);
            let triaged = self.triage.triage(parsed, leaks);
            emit_alert(&triaged, &mut self.seen_bugs);
            let _ = self.writer.send(triaged).await;
        }
        self.writer.shutdown().await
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
    let mut pipeline = WatchPipeline::new(writer, service, env, &config);

    println!(
        "PulseLog watching {} -> {} (Ctrl+C to stop)",
        file_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "stdin".to_string()),
        db_path.display()
    );

    match file_path {
        None => watch_stdin(&mut pipeline).await?,
        Some(path) => watch_file(&path, &mut pipeline).await?,
    }

    let totals = pipeline.finish().await?;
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

async fn watch_stdin(pipeline: &mut WatchPipeline) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let mut lines = BufReader::new(stdin).lines();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            next = lines.next_line() => {
                match next? {
                    Some(line) => pipeline.process_line(&line).await?,
                    None => break,
                }
            }
        }
    }
    Ok(())
}

async fn watch_file(
    path: &Path,
    pipeline: &mut WatchPipeline,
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
                    pipeline.process_line(&line_buf).await?;
                }
            }
        }
    }
    Ok(())
}

fn emit_alert(triaged: &TriagedEvent, seen_bugs: &mut BoundedBugSet) {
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
