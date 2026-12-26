use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};
use thiserror::Error;
use tokio::sync::oneshot;

use crate::config::PulseConfig;
use crate::db::{open_writer_conn, shrink_memory};
use crate::model::{Lane, TriagedEvent};

#[derive(Debug, Default, Clone, Copy)]
pub struct BatchStats {
    pub processed: usize,
    pub stored_logs: usize,
    pub noise_events: usize,
    pub bugs: usize,
    pub security_events: usize,
    pub anomalies: usize,
    pub secret_leaks: usize,
}

#[derive(Debug, Error)]
pub enum WriterError {
    #[error("writer channel is full (backpressure)")]
    ChannelFull,
    #[error("writer channel is closed")]
    ChannelClosed,
    #[error("sqlite writer error: {0}")]
    Sqlite(String),
}

enum WriterCommand {
    Event(Box<TriagedEvent>),
    Flush(oneshot::Sender<Result<BatchStats, String>>),
    Shutdown(oneshot::Sender<Result<BatchStats, String>>),
}

#[derive(Clone)]
pub struct AsyncWriterHandle {
    tx: SyncSender<WriterCommand>,
}

impl AsyncWriterHandle {
    pub fn spawn(db_path: PathBuf, config: PulseConfig) -> rusqlite::Result<Self> {
        let mut conn = open_writer_conn(&db_path, &config)?;
        let capacity = config.channel_capacity.max(16);
        let batch_size = config.batch_size.max(1);
        let flush_interval = Duration::from_millis(config.flush_interval_ms.max(10));
        let (tx, rx) = sync_channel::<WriterCommand>(capacity);

        thread::Builder::new()
            .name("pulselog-writer".to_string())
            .spawn(move || {
                let mut buffer: Vec<TriagedEvent> = Vec::with_capacity(batch_size.min(512));
                let mut last_flush = Instant::now();
                let mut totals = BatchStats::default();

                loop {
                    let cmd = if buffer.is_empty() {
                        rx.recv().ok()
                    } else {
                        let wait = flush_interval.saturating_sub(last_flush.elapsed());
                        if wait.is_zero() {
                            if let Ok(stats) = write_batch(&mut conn, &buffer) {
                                add_stats(&mut totals, stats);
                            }
                            buffer.clear();
                            last_flush = Instant::now();
                            continue;
                        }
                        match rx.recv_timeout(wait) {
                            Ok(c) => Some(c),
                            Err(RecvTimeoutError::Timeout) => {
                                if let Ok(stats) = write_batch(&mut conn, &buffer) {
                                    add_stats(&mut totals, stats);
                                }
                                buffer.clear();
                                last_flush = Instant::now();
                                continue;
                            }
                            Err(RecvTimeoutError::Disconnected) => None,
                        }
                    };

                    match cmd {
                        Some(WriterCommand::Event(evt)) => {
                            buffer.push(*evt);
                            if buffer.len() >= batch_size {
                                if let Ok(stats) = write_batch(&mut conn, &buffer) {
                                    add_stats(&mut totals, stats);
                                }
                                buffer.clear();
                                last_flush = Instant::now();
                            }
                        }
                        Some(WriterCommand::Flush(ack)) => {
                            let res = if buffer.is_empty() {
                                Ok(totals)
                            } else {
                                match write_batch(&mut conn, &buffer) {
                                    Ok(stats) => {
                                        add_stats(&mut totals, stats);
                                        buffer.clear();
                                        last_flush = Instant::now();
                                        Ok(totals)
                                    }
                                    Err(e) => Err(e.to_string()),
                                }
                            };
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::Shutdown(ack)) => {
                            loop {
                                match rx.try_recv() {
                                    Ok(WriterCommand::Event(evt)) => buffer.push(*evt),
                                    Ok(WriterCommand::Flush(_))
                                    | Ok(WriterCommand::Shutdown(_)) => {}
                                    Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => {
                                        break
                                    }
                                }
                            }
                            let res = if buffer.is_empty() {
                                let _ = shrink_memory(&conn);
                                Ok(totals)
                            } else {
                                match write_batch(&mut conn, &buffer) {
                                    Ok(stats) => {
                                        add_stats(&mut totals, stats);
                                        buffer.clear();
                                        let _ = shrink_memory(&conn);
                                        Ok(totals)
                                    }
                                    Err(e) => Err(e.to_string()),
                                }
                            };
                            let _ = ack.send(res);
                            break;
                        }
                        None => {
                            if !buffer.is_empty() {
                                let _ = write_batch(&mut conn, &buffer);
                                buffer.clear();
                            }
                            let _ = shrink_memory(&conn);
                            break;
                        }
                    }
                }
            })
            .expect("failed to spawn pulselog-writer thread");

        Ok(Self { tx })
    }

    pub fn try_send(&self, event: TriagedEvent) -> Result<(), WriterError> {
        self.tx
            .try_send(WriterCommand::Event(Box::new(event)))
            .map_err(|err| match err {
                TrySendError::Full(_) => WriterError::ChannelFull,
                TrySendError::Disconnected(_) => WriterError::ChannelClosed,
            })
    }

    pub async fn send(&self, event: TriagedEvent) -> Result<(), WriterError> {
        let mut cmd = WriterCommand::Event(Box::new(event));
        loop {
            match self.tx.try_send(cmd) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(returned)) => {
                    cmd = returned;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(TrySendError::Disconnected(_)) => return Err(WriterError::ChannelClosed),
            }
        }
    }

    pub async fn flush(&self) -> Result<BatchStats, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::Flush(ack_tx)).await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn shutdown(&self) -> Result<BatchStats, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::Shutdown(ack_tx)).await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    async fn send_control(&self, mut cmd: WriterCommand) -> Result<(), WriterError> {
        loop {
            match self.tx.try_send(cmd) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(returned)) => {
                    cmd = returned;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(TrySendError::Disconnected(_)) => return Err(WriterError::ChannelClosed),
            }
        }
    }
}

pub fn write_batch(conn: &mut Connection, batch: &[TriagedEvent]) -> rusqlite::Result<BatchStats> {
    if batch.is_empty() {
        return Ok(BatchStats::default());
    }

    let mut stats = BatchStats::default();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut deploy_cache: HashMap<String, Vec<(i64, String)>> = HashMap::new();

    {
        let mut insert_log = tx.prepare_cached(
            "
            INSERT INTO logs (
                ts_ms, service, env, lane, level, method, path, status_code,
                latency_ms, trace_id, user_ref, ip_hash, fingerprint,
                repeat_count, message, stacktrace, metadata_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
            ",
        )?;

        let mut upsert_metric = tx.prepare_cached(
            "
            INSERT INTO metrics_1m (
                bucket_ms, service, total_events, noise_events, error_events,
                security_events, anomaly_events, lat_b50, lat_b150, lat_b500,
                lat_b1500, lat_binf, lat_sum_ms, lat_count
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(bucket_ms, service) DO UPDATE SET
                total_events    = total_events    + excluded.total_events,
                noise_events    = noise_events    + excluded.noise_events,
                error_events    = error_events    + excluded.error_events,
                security_events = security_events + excluded.security_events,
                anomaly_events  = anomaly_events  + excluded.anomaly_events,
                lat_b50         = lat_b50         + excluded.lat_b50,
                lat_b150        = lat_b150        + excluded.lat_b150,
                lat_b500        = lat_b500        + excluded.lat_b500,
                lat_b1500       = lat_b1500       + excluded.lat_b1500,
                lat_binf        = lat_binf        + excluded.lat_binf,
                lat_sum_ms      = lat_sum_ms      + excluded.lat_sum_ms,
                lat_count       = lat_count       + excluded.lat_count
            ",
        )?;

        let mut upsert_bug = tx.prepare_cached(
            "
            INSERT INTO bug_incidents (
                fingerprint, service, level, sample_pattern, sample_message,
                sample_stacktrace, blackbox_json, occurrences, first_seen_ms,
                last_seen_ms, first_deploy_version, status
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'open')
            ON CONFLICT(fingerprint) DO UPDATE SET
                occurrences       = occurrences + excluded.occurrences,
                last_seen_ms      = MAX(last_seen_ms, excluded.last_seen_ms),
                sample_stacktrace = COALESCE(sample_stacktrace, excluded.sample_stacktrace),
                blackbox_json     = COALESCE(blackbox_json, excluded.blackbox_json)
            ",
        )?;

        let mut upsert_security = tx.prepare_cached(
            "
            INSERT INTO security_events (
                bucket_ms, service, attack_type, severity, ip_hash, path,
                sample_message, occurrences, first_seen_ms, last_seen_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)
            ON CONFLICT(bucket_ms, service, attack_type, ip_hash) DO UPDATE SET
                occurrences  = occurrences + 1,
                last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms),
                path         = COALESCE(path, excluded.path)
            ",
        )?;

        let mut upsert_leak = tx.prepare_cached(
            "
            INSERT INTO secret_leaks (
                service, path, secret_kind, redacted_sample, occurrences,
                first_seen_ms, last_seen_ms
            ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)
            ON CONFLICT(service, path, secret_kind) DO UPDATE SET
                occurrences     = occurrences + 1,
                last_seen_ms    = MAX(last_seen_ms, excluded.last_seen_ms),
                redacted_sample = excluded.redacted_sample
            ",
        )?;

        let mut insert_anomaly = tx.prepare_cached(
            "
            INSERT INTO anomalies (
                ts_ms, service, anomaly_kind, severity, score, reason, path, sample_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ",
        )?;

        let mut service_deploys_stmt = tx.prepare_cached(
            "
            SELECT ts_ms, version FROM deploys
            WHERE service = ?1
            ORDER BY ts_ms ASC
            ",
        )?;

        for item in batch {
            stats.processed += 1;
            let ev = &item.event;
            let bucket_ms = (ev.ts_ms / 60_000) * 60_000;
            let repeat = i64::from(item.repeat_count.max(1));

            let is_noise = item.lane == Lane::Noise;
            let is_bug = item.lane == Lane::Bugs;
            let is_sec = item.lane == Lane::Security;
            let is_anom = item.lane == Lane::Anomalies;

            let (b50, b150, b500, b1500, binf, lat_sum, lat_cnt) = match ev.latency_ms {
                Some(ms) if ms >= 0.0 => {
                    if ms < 50.0 {
                        (repeat, 0, 0, 0, 0, ms * repeat as f64, repeat)
                    } else if ms < 150.0 {
                        (0, repeat, 0, 0, 0, ms * repeat as f64, repeat)
                    } else if ms < 500.0 {
                        (0, 0, repeat, 0, 0, ms * repeat as f64, repeat)
                    } else if ms < 1500.0 {
                        (0, 0, 0, repeat, 0, ms * repeat as f64, repeat)
                    } else {
                        (0, 0, 0, 0, repeat, ms * repeat as f64, repeat)
                    }
                }
                _ => (0, 0, 0, 0, 0, 0.0, 0),
            };

            upsert_metric.execute(params![
                bucket_ms,
                ev.service,
                repeat,
                if is_noise { repeat } else { 0 },
                if is_bug { repeat } else { 0 },
                if is_sec { repeat } else { 0 },
                if is_anom { repeat } else { 0 },
                b50,
                b150,
                b500,
                b1500,
                binf,
                lat_sum,
                lat_cnt,
            ])?;

            // Secret leaks are recorded even if event is otherwise traffic/bug/security
            for leak in &item.leaks {
                upsert_leak.execute(params![
                    leak.service,
                    leak.path,
                    leak.secret_kind,
                    leak.redacted_sample,
                    leak.ts_ms,
                    leak.ts_ms,
                ])?;
                stats.secret_leaks += 1;
            }

            if is_noise {
                stats.noise_events += 1;
                continue;
            }

            insert_log.execute(params![
                ev.ts_ms,
                ev.service,
                ev.env,
                item.lane.as_str(),
                ev.level.as_str(),
                ev.method,
                ev.path,
                ev.status_code.map(i64::from),
                ev.latency_ms,
                ev.trace_id,
                ev.user_ref,
                ev.ip_hash,
                ev.fingerprint,
                repeat,
                ev.message,
                ev.stacktrace,
                ev.metadata_json,
            ])?;
            stats.stored_logs += 1;

            if is_bug {
                let deploys = if let Some(cached) = deploy_cache.get(&ev.service) {
                    cached
                } else {
                    let rows = service_deploys_stmt
                        .query_map(params![ev.service], |row| Ok((row.get(0)?, row.get(1)?)))?
                        .collect::<rusqlite::Result<Vec<(i64, String)>>>()?;
                    deploy_cache.entry(ev.service.clone()).or_insert(rows)
                };
                let pos = deploys.partition_point(|(ts, _)| *ts <= ev.ts_ms);
                let deploy_version = if pos > 0 {
                    Some(deploys[pos - 1].1.clone())
                } else {
                    None
                };

                let blackbox_json = item
                    .blackbox_context
                    .as_ref()
                    .and_then(|ctx| serde_json::to_string(ctx).ok());

                upsert_bug.execute(params![
                    ev.fingerprint,
                    ev.service,
                    ev.level.as_str(),
                    ev.pattern,
                    ev.message,
                    ev.stacktrace,
                    blackbox_json,
                    repeat,
                    ev.ts_ms,
                    ev.ts_ms,
                    deploy_version,
                ])?;
                stats.bugs += 1;
            }

            if let Some(sec) = &item.security {
                upsert_security.execute(params![
                    bucket_ms,
                    sec.service,
                    sec.attack_type,
                    sec.severity.as_str(),
                    sec.ip_hash,
                    sec.path,
                    sec.sample_message,
                    sec.ts_ms,
                    sec.ts_ms,
                ])?;
                stats.security_events += 1;
            }

            if let Some(anom) = &item.anomaly {
                insert_anomaly.execute(params![
                    anom.ts_ms,
                    anom.service,
                    anom.anomaly_kind,
                    anom.severity.as_str(),
                    anom.score,
                    anom.reason,
                    anom.path,
                    anom.sample_message,
                ])?;
                stats.anomalies += 1;
            }
        }
    }

    tx.commit()?;
    Ok(stats)
}

fn add_stats(dst: &mut BatchStats, src: BatchStats) {
    dst.processed += src.processed;
    dst.stored_logs += src.stored_logs;
    dst.noise_events += src.noise_events;
    dst.bugs += src.bugs;
    dst.security_events += src.security_events;
    dst.anomalies += src.anomalies;
    dst.secret_leaks += src.secret_leaks;
}
