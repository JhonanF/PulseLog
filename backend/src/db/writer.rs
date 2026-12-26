use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};
use thiserror::Error;
use tokio::sync::oneshot;

use crate::alerts::AlertRuleRow;
use crate::config::PulseConfig;
use crate::db::{open_writer_conn, record_deploy, shrink_memory};
use crate::model::{DeployMarker, Lane, TriagedEvent};

#[derive(Debug, Clone)]
pub struct AlertDeliveryRecord {
    pub rule_id: String,
    pub ts_ms: i64,
    pub severity: String,
    pub summary: String,
    pub payload_json: String,
    pub delivered: bool,
    pub error_msg: Option<String>,
    pub update_last_fired: bool,
}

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
    UpdateBugStatus {
        fingerprint: String,
        status: String,
        ack: oneshot::Sender<Result<bool, String>>,
    },
    RecordDeploy {
        marker: DeployMarker,
        ack: oneshot::Sender<Result<(), String>>,
    },
    CreateApiKey {
        id: String,
        name: String,
        key_prefix: String,
        key_hash: String,
        scopes: String,
        created_at_ms: i64,
        ack: oneshot::Sender<Result<(), String>>,
    },
    RevokeApiKey {
        id: String,
        revoked_at_ms: i64,
        ack: oneshot::Sender<Result<bool, String>>,
    },
    CreateAlertRule {
        rule: Box<AlertRuleRow>,
        ack: oneshot::Sender<Result<(), String>>,
    },
    DeleteAlertRule {
        id: String,
        ack: oneshot::Sender<Result<bool, String>>,
    },
    RecordAlertDelivery {
        delivery: Box<AlertDeliveryRecord>,
        ack: oneshot::Sender<Result<(), String>>,
    },
    RunRetention {
        cutoff_ts_ms: i64,
        batch_size: usize,
        max_batches: usize,
        ack: oneshot::Sender<Result<u64, String>>,
    },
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
                        Some(WriterCommand::UpdateBugStatus {
                            fingerprint,
                            status,
                            ack,
                        }) => {
                            let res = conn
                                .execute(
                                    "UPDATE bug_incidents SET status = ?1 WHERE fingerprint = ?2",
                                    params![status, fingerprint],
                                )
                                .map(|rows| rows > 0)
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::RecordDeploy { marker, ack }) => {
                            let res = record_deploy(&conn, &marker).map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::CreateApiKey {
                            id,
                            name,
                            key_prefix,
                            key_hash,
                            scopes,
                            created_at_ms,
                            ack,
                        }) => {
                            let res = conn
                                .execute(
                                    "
                                    INSERT INTO api_keys (id, name, key_prefix, key_hash, scopes, created_at_ms)
                                    VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                                    ",
                                    params![id, name, key_prefix, key_hash, scopes, created_at_ms],
                                )
                                .map(|_| ())
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::RevokeApiKey {
                            id,
                            revoked_at_ms,
                            ack,
                        }) => {
                            let res = conn
                                .execute(
                                    "UPDATE api_keys SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
                                    params![revoked_at_ms, id],
                                )
                                .map(|rows| rows > 0)
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::CreateAlertRule { rule, ack }) => {
                            let res = conn
                                .execute(
                                    "
                                    INSERT INTO alert_rules (
                                        id, name, service, condition_type, threshold,
                                        window_sec, cooldown_sec, webhook_url, enabled, last_fired_ms
                                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                                    ",
                                    params![
                                        rule.id,
                                        rule.name,
                                        rule.service,
                                        rule.condition_type,
                                        rule.threshold,
                                        rule.window_sec,
                                        rule.cooldown_sec,
                                        rule.webhook_url,
                                        i64::from(rule.enabled),
                                        rule.last_fired_ms,
                                    ],
                                )
                                .map(|_| ())
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::DeleteAlertRule { id, ack }) => {
                            let res = conn
                                .execute("DELETE FROM alert_rules WHERE id = ?1", params![id])
                                .map(|rows| rows > 0)
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::RecordAlertDelivery { delivery, ack }) => {
                            let res = execute_record_alert_delivery(&mut conn, &delivery)
                                .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::RunRetention {
                            cutoff_ts_ms,
                            batch_size,
                            max_batches,
                            ack,
                        }) => {
                            let res = execute_retention_batches(
                                &mut conn,
                                cutoff_ts_ms,
                                batch_size,
                                max_batches,
                            )
                            .map_err(|e| e.to_string());
                            let _ = ack.send(res);
                        }
                        Some(WriterCommand::Shutdown(ack)) => {
                            loop {
                                match rx.try_recv() {
                                    Ok(WriterCommand::Event(evt)) => buffer.push(*evt),
                                    Ok(
                                        WriterCommand::Flush(_)
                                        | WriterCommand::Shutdown(_)
                                        | WriterCommand::UpdateBugStatus { .. }
                                        | WriterCommand::RecordDeploy { .. }
                                        | WriterCommand::CreateApiKey { .. }
                                        | WriterCommand::RevokeApiKey { .. }
                                        | WriterCommand::CreateAlertRule { .. }
                                        | WriterCommand::DeleteAlertRule { .. }
                                        | WriterCommand::RecordAlertDelivery { .. }
                                        | WriterCommand::RunRetention { .. },
                                    ) => {}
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

    pub async fn update_bug_status(
        &self,
        fingerprint: String,
        status: String,
    ) -> Result<bool, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::UpdateBugStatus {
            fingerprint,
            status,
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn record_deploy(&self, marker: DeployMarker) -> Result<(), WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::RecordDeploy {
            marker,
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn create_api_key(
        &self,
        id: String,
        name: String,
        key_prefix: String,
        key_hash: String,
        scopes: String,
        created_at_ms: i64,
    ) -> Result<(), WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::CreateApiKey {
            id,
            name,
            key_prefix,
            key_hash,
            scopes,
            created_at_ms,
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn revoke_api_key(
        &self,
        id: String,
        revoked_at_ms: i64,
    ) -> Result<bool, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::RevokeApiKey {
            id,
            revoked_at_ms,
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn create_alert_rule(&self, rule: AlertRuleRow) -> Result<(), WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::CreateAlertRule {
            rule: Box::new(rule),
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn delete_alert_rule(&self, id: String) -> Result<bool, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::DeleteAlertRule { id, ack: ack_tx })
            .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn record_alert_delivery(
        &self,
        delivery: AlertDeliveryRecord,
    ) -> Result<(), WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::RecordAlertDelivery {
            delivery: Box::new(delivery),
            ack: ack_tx,
        })
        .await?;
        ack_rx
            .await
            .map_err(|_| WriterError::ChannelClosed)?
            .map_err(WriterError::Sqlite)
    }

    pub async fn run_retention(
        &self,
        cutoff_ts_ms: i64,
        batch_size: usize,
        max_batches: usize,
    ) -> Result<u64, WriterError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_control(WriterCommand::RunRetention {
            cutoff_ts_ms,
            batch_size: batch_size.max(100),
            max_batches: max_batches.max(1),
            ack: ack_tx,
        })
        .await?;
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

fn execute_record_alert_delivery(
    conn: &mut Connection,
    delivery: &AlertDeliveryRecord,
) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if delivery.update_last_fired {
        tx.execute(
            "UPDATE alert_rules SET last_fired_ms = ?1 WHERE id = ?2",
            params![delivery.ts_ms, delivery.rule_id],
        )?;
    }
    tx.execute(
        "
        INSERT INTO alert_history (
            rule_id, ts_ms, severity, summary, payload_json, delivered, error_msg
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ",
        params![
            delivery.rule_id,
            delivery.ts_ms,
            delivery.severity,
            delivery.summary,
            delivery.payload_json,
            i64::from(delivery.delivered),
            delivery.error_msg,
        ],
    )?;
    tx.commit()
}

fn execute_retention_batches(
    conn: &mut Connection,
    cutoff_ts_ms: i64,
    batch_size: usize,
    max_batches: usize,
) -> rusqlite::Result<u64> {
    let mut deleted_logs = 0u64;
    let chunk_limit = batch_size as i64;

    for _ in 0..max_batches {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "
            DELETE FROM logs
            WHERE id IN (
                SELECT id FROM logs
                WHERE ts_ms < ?1
                LIMIT ?2
            )
            ",
            params![cutoff_ts_ms, chunk_limit],
        )?;
        tx.commit()?;
        deleted_logs += affected as u64;
        if affected < batch_size {
            break;
        }
    }

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM anomalies WHERE ts_ms < ?1",
        params![cutoff_ts_ms],
    )?;
    tx.execute(
        "DELETE FROM security_events WHERE last_seen_ms < ?1",
        params![cutoff_ts_ms],
    )?;
    tx.execute(
        "DELETE FROM metrics_1m WHERE bucket_ms < ?1",
        params![cutoff_ts_ms],
    )?;
    tx.execute(
        "DELETE FROM alert_history WHERE ts_ms < ?1",
        params![cutoff_ts_ms],
    )?;
    tx.commit()?;

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;");
    let _ = shrink_memory(conn);
    Ok(deleted_logs)
}
