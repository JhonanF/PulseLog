use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::watch;

use crate::alerts::evaluate_rules_once;
use crate::api::{build_router_with_options, AppStateInner};
use crate::cli::demo::seed_demo_if_empty;
use crate::config::PulseConfig;
use crate::db::{daily_db_path, AsyncWriterHandle, DbReader};
use crate::security::{bootstrap_admin_key, KeyVerifier};

pub async fn run_serve(
    bind_override: Option<String>,
    explicit_db: Option<PathBuf>,
    demo: bool,
    no_ui: bool,
    config: PulseConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let now_ms = Utc::now().timestamp_millis();
    let bind_addr = bind_override.unwrap_or_else(|| config.bind_addr.clone());
    let db_path = explicit_db.unwrap_or_else(|| daily_db_path(&config.data_dir, now_ms));

    if bind_addr.starts_with("0.0.0.0:") || bind_addr.starts_with("[::]:") {
        eprintln!(
            "warning: binding to {bind_addr} exposes PulseLog to external networks; prefer 127.0.0.1:8080 behind SSH tunnel or Tailscale"
        );
    }

    let writer = AsyncWriterHandle::spawn(db_path.clone(), config.clone())?;
    let keys = KeyVerifier::new();

    {
        let reader = DbReader::open(&db_path, &config)?;
        if let Some(generated_key) =
            bootstrap_admin_key(&writer, reader.conn(), config.admin_key.as_deref()).await?
        {
            println!("Bootstrap admin API key (shown once): {generated_key}");
        }
        keys.reload_from_conn(reader.conn())?;
    }

    let state = Arc::new(AppStateInner::new(
        db_path.clone(),
        config.clone(),
        writer.clone(),
        keys,
    ));

    if demo {
        let seeded =
            seed_demo_if_empty(&db_path, &config, &writer, &state.xray, &state.triage).await?;
        if seeded > 0 {
            println!("Demo dataset seeded ({seeded} events across all triage lanes).");
        }
    }

    let (stop_tx, stop_rx) = watch::channel(false);

    let bg_state = state.clone();
    let bg_task = tokio::spawn(async move {
        let mut alert_tick = tokio::time::interval(Duration::from_secs(
            bg_state.config.alert_eval_interval_sec.max(5),
        ));
        let mut retention_tick = tokio::time::interval(Duration::from_secs(3600));
        let mut rx = stop_rx;

        // Skip immediate startup tick so tests and first boot do not run heavy scans synchronously.
        alert_tick.tick().await;
        retention_tick.tick().await;

        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
                _ = alert_tick.tick() => {
                    let ts = Utc::now().timestamp_millis();
                    let _ = evaluate_rules_once(
                        &bg_state.db_path,
                        &bg_state.config,
                        &bg_state.writer,
                        &bg_state.http_client,
                        ts,
                    )
                    .await;
                }
                _ = retention_tick.tick() => {
                    let retention_ms = i64::from(bg_state.config.retention_days.max(1)) * 86_400_000;
                    let cutoff = Utc::now().timestamp_millis().saturating_sub(retention_ms);
                    let _ = bg_state
                        .writer
                        .run_retention(cutoff, bg_state.config.retention_batch_size, 20)
                        .await;
                }
            }
        }
    });

    let router = build_router_with_options(state, !no_ui);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;

    println!(
        "PulseLog HTTP server listening on http://{bind_addr} (ui={}) -> {}",
        !no_ui,
        db_path.display()
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    let _ = stop_tx.send(true);
    let _ = bg_task.await;

    let totals = writer.shutdown().await?;
    println!(
        "PulseLog server stopped cleanly. processed={} stored={} noise={} bugs={} security={} leaks={} anomalies={}",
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
