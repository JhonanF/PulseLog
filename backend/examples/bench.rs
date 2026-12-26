use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use pulselog::config::PulseConfig;
use pulselog::db::{open_writer_conn, write_batch, DbReader};
use pulselog::model::{Lane, TriagedEvent};
use pulselog::triage::TriageEngine;
use pulselog::xray::XRayEngine;

const DEFAULT_COUNTS: &[usize] = &[100_000, 1_000_000];
const BATCH_SIZE: usize = 2_000;
const QUERY_ITERATIONS: usize = 100;

struct BenchResult {
    count: usize,
    elapsed_sec: f64,
    logs_per_sec: f64,
    stored_rows: usize,
    noise_filtered: usize,
    db_bytes: u64,
    fts_p50_ms: f64,
    fts_p95_ms: f64,
    fts_p99_ms: f64,
}

fn parse_counts_arg() -> Vec<usize> {
    let args: Vec<String> = env::args().collect();
    for idx in 0..args.len() {
        if args[idx] == "--counts" {
            if let Some(raw) = args.get(idx + 1) {
                let parsed: Vec<usize> = raw
                    .split(',')
                    .filter_map(|s| s.trim().replace('_', "").parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .collect();
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }
    DEFAULT_COUNTS.to_vec()
}

fn build_synthetic_line(idx: usize, ts_ms: i64, synthetic_secret: &str) -> String {
    let rem = idx % 20;
    match rem {
        0..=5 => format!(
            r#"{{"ts_ms":{ts_ms},"service":"gateway","env":"prod","level":"INFO","method":"GET","path":"/health","status_code":200,"latency_ms":1.2,"message":"healthcheck ok"}}"#
        ),
        6..=8 => format!(
            r#"{{"ts_ms":{ts_ms},"service":"frontend","env":"prod","level":"INFO","method":"GET","path":"/assets/app.bundle.js","status_code":200,"latency_ms":2.4,"message":"static asset served"}}"#
        ),
        9..=15 => {
            let latency = 18.0 + ((idx % 45) as f64);
            format!(
                r#"{{"ts_ms":{ts_ms},"service":"checkout-api","env":"prod","level":"INFO","method":"POST","path":"/api/orders","status_code":200,"latency_ms":{latency:.1},"trace_id":"tr-{idx}","message":"order processed #{idx}"}}"#
            )
        }
        16 | 17 => format!(
            r#"{{"ts_ms":{ts_ms},"service":"checkout-api","env":"prod","level":"ERROR","method":"POST","path":"/api/payments","status_code":502,"latency_ms":1450.5,"trace_id":"tr-{idx}","message":"upstream payment gateway timeout for order #{idx}"}}"#
        ),
        18 => {
            let ip_last = (idx % 250) + 1;
            format!(
                r#"{{"ts_ms":{ts_ms},"service":"auth-service","env":"prod","level":"WARN","method":"GET","path":"/wp-admin/install.php?step=1","status_code":404,"ip":"198.51.100.{ip_last}","message":"scanner probe detected"}}"#
            )
        }
        _ => {
            if idx % 1000 == 19 {
                format!(
                    r#"{{"ts_ms":{ts_ms},"service":"billing-worker","env":"prod","level":"WARN","path":"/api/webhooks","message":"provider auth failed key={synthetic_secret}"}}"#
                )
            } else {
                format!(
                    r#"{{"ts_ms":{ts_ms},"service":"checkout-api","env":"prod","level":"WARN","method":"POST","path":"/api/orders","status_code":200,"latency_ms":2400.0,"message":"slow upstream response for order #{idx}"}}"#
                )
            }
        }
    }
}

fn total_db_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let base = db_path.to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        total += fs::metadata(sidecar).map(|m| m.len()).unwrap_or(0);
    }
    total
}

fn percentile_ms(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn read_linux_peak_rss_mb() -> Option<f64> {
    let content = fs::read_to_string("/proc/self/status").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

fn run_single_benchmark(count: usize) -> Result<BenchResult, Box<dyn std::error::Error>> {
    let config = PulseConfig::from_env();
    let temp_dir = env::temp_dir().join(format!("pulselog_bench_{}_{}", std::process::id(), count));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir)?;
    let db_path = temp_dir.join("bench.db");

    let mut writer_conn = open_writer_conn(&db_path, &config)?;
    let xray = XRayEngine::new("bench-salt-2026");
    let mut triage = TriageEngine::new(config.noise_paths.clone());

    let synthetic_secret = format!("{}_{}", "sk_live", "benchmark0123456789abcdef");
    let base_ts_ms = Utc::now().timestamp_millis() - 60_000;

    let mut batch: Vec<TriagedEvent> = Vec::with_capacity(BATCH_SIZE);
    let mut stored_rows = 0usize;
    let mut noise_filtered = 0usize;

    let start = Instant::now();
    for idx in 0..count {
        let ts_ms = base_ts_ms + (idx as i64 % 60_000);
        let line = build_synthetic_line(idx, ts_ms, &synthetic_secret);
        let (parsed, leaks) = xray.inspect(&line, None, "bench", "prod", ts_ms);
        let triaged = triage.triage(parsed, leaks);
        if triaged.lane == Lane::Noise {
            noise_filtered += 1;
        } else {
            stored_rows += 1;
        }
        batch.push(triaged);

        if batch.len() >= BATCH_SIZE {
            write_batch(&mut writer_conn, &batch)?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        write_batch(&mut writer_conn, &batch)?;
        batch.clear();
    }
    let elapsed = start.elapsed();

    writer_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let db_bytes = total_db_bytes(&db_path);

    let reader = DbReader::open(&db_path, &config)?;
    let queries = [
        ("gateway timeout", Some(Lane::Bugs), Some("checkout-api")),
        ("scanner probe", Some(Lane::Security), None),
        ("order processed", Some(Lane::Traffic), Some("checkout-api")),
        ("slow upstream", None, None),
    ];

    let mut latencies_ms: Vec<f64> = Vec::with_capacity(QUERY_ITERATIONS);
    for i in 0..QUERY_ITERATIONS {
        let (q, lane, svc) = queries[i % queries.len()];
        let q_start = Instant::now();
        let _rows = reader.search_fts(q, lane, svc, 50)?;
        latencies_ms.push(duration_to_ms(q_start.elapsed()));
    }
    latencies_ms.sort_by(|a, b| a.total_cmp(b));

    drop(reader);
    drop(writer_conn);
    let _ = fs::remove_dir_all(&temp_dir);

    let elapsed_sec = elapsed.as_secs_f64().max(0.000_001);
    Ok(BenchResult {
        count,
        elapsed_sec,
        logs_per_sec: (count as f64) / elapsed_sec,
        stored_rows,
        noise_filtered,
        db_bytes,
        fts_p50_ms: percentile_ms(&latencies_ms, 0.50),
        fts_p95_ms: percentile_ms(&latencies_ms, 0.95),
        fts_p99_ms: percentile_ms(&latencies_ms, 0.99),
    })
}

fn duration_to_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let counts = parse_counts_arg();
    println!("| Logs | Elapsed | Throughput | Noise Filtered | Indexed Rows | SQLite DB Size | FTS5 p50 | FTS5 p95 | FTS5 p99 |");
    println!("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");

    for count in counts {
        let r = run_single_benchmark(count)?;
        let noise_pct = (r.noise_filtered as f64 / r.count as f64) * 100.0;
        let db_mb = (r.db_bytes as f64) / (1024.0 * 1024.0);
        println!(
            "| {} | {:.2}s | {:.0} logs/s | {:.1}% | {} | {:.2} MB | {:.2} ms | {:.2} ms | {:.2} ms |",
            r.count,
            r.elapsed_sec,
            r.logs_per_sec,
            noise_pct,
            r.stored_rows,
            db_mb,
            r.fts_p50_ms,
            r.fts_p95_ms,
            r.fts_p99_ms
        );
    }

    if let Some(peak_rss_mb) = read_linux_peak_rss_mb() {
        println!("\nPeak RSS (VmHWM): {:.2} MB", peak_rss_mb);
    }

    Ok(())
}
