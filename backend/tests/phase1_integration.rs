use std::fs;
use std::process::Command;
use std::thread;

use tempfile::tempdir;

use pulselog::cli::scan::run_scan_file;
use pulselog::config::PulseConfig;
use pulselog::db::{
    diff_databases, open_writer_conn, record_deploy, write_batch, AsyncWriterHandle, DbReader,
};
use pulselog::model::{DeployMarker, Lane, LogLevel};
use pulselog::triage::anomaly::MAX_TRACKED_SERVICES;
use pulselog::triage::blackbox::format_github_issue_markdown;
use pulselog::triage::security::MAX_TRACKED_IPS;
use pulselog::triage::{AnomalyDetector, SecurityDetector, TriageEngine};
use pulselog::xray::multiline::MAX_STACKTRACE_BYTES;
use pulselog::xray::{normalize_and_fingerprint, MultilineAssembler, XRayEngine};

fn test_config() -> PulseConfig {
    PulseConfig {
        ip_salt: "test-salt-2026-12-25".to_string(),
        ..PulseConfig::default()
    }
}

#[test]
fn test_multiline_python_traceback_and_ansi_strip() {
    let mut asm = MultilineAssembler::new();
    let lines = [
        "\x1b[31mERROR\x1b[0m checkout-api: payment failed",
        "Traceback (most recent call last):",
        "  File \"/app/pay.py\", line 42, in charge",
        "    raise TimeoutError(\"stripe timeout\")",
        "TimeoutError: stripe timeout",
        "INFO checkout-api: recovered worker",
    ];

    let mut events = Vec::new();
    for line in lines {
        if let Some(ev) = asm.push_line(line) {
            events.push(ev);
        }
    }
    if let Some(ev) = asm.flush() {
        events.push(ev);
    }

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, "ERROR checkout-api: payment failed");
    let stack = events[0].1.as_deref().expect("expected python stacktrace");
    assert!(stack.contains("Traceback (most recent call last):"));
    assert!(stack.contains("TimeoutError: stripe timeout"));
    assert!(events[1].0.starts_with("INFO checkout-api:"));
    assert!(events[1].1.is_none());
}

#[test]
fn test_multiline_node_stacktrace_and_32kb_cap() {
    let mut asm = MultilineAssembler::new();
    assert!(asm
        .push_line("Error: Cannot read properties of undefined")
        .is_none());
    for i in 0..800 {
        let frame =
            format!("    at handler_{i} (/very/long/path/to/service/module/file_{i}.js:{i}:12)");
        assert!(asm.push_line(&frame).is_none());
    }
    let (head, stack) = asm.flush().expect("expected flushed node error");
    assert!(head.contains("Cannot read properties"));
    let stack = stack.expect("expected stacktrace");
    assert!(stack.len() <= MAX_STACKTRACE_BYTES + 64);
    assert!(stack.contains("[stacktrace truncated]"));
}

#[test]
fn test_parser_cascade_json_pino_and_extras() {
    let xray = XRayEngine::new("salt");
    let line = r#"{"ts_ms":1766701200000,"level":50,"service":"billing","method":"POST","path":"/api/charge","status":502,"latency_ms":1482.5,"trace_id":"trc_abc","provider":"stripe","retry":2,"msg":"Upstream timeout"}"#;
    let (ev, leaks) = xray.inspect(line, None, "fallback", "prod", 1);

    assert!(leaks.is_empty());
    assert_eq!(ev.service, "billing");
    assert_eq!(ev.level, LogLevel::Error);
    assert_eq!(ev.method.as_deref(), Some("POST"));
    assert_eq!(ev.path.as_deref(), Some("/api/charge"));
    assert_eq!(ev.status_code, Some(502));
    assert_eq!(ev.latency_ms, Some(1482.5));
    assert_eq!(ev.trace_id.as_deref(), Some("trc_abc"));
    assert_eq!(ev.message, "Upstream timeout");
    let meta = ev.metadata_json.expect("expected metadata json");
    assert!(meta.contains("\"provider\":\"stripe\""));
}

#[test]
fn test_parser_cascade_logfmt_nginx_uvicorn_and_malformed() {
    let xray = XRayEngine::new("salt");

    let logfmt = r#"level=warn service=auth method=POST path=/login status=401 latency=120ms msg="invalid creds" attempt=3"#;
    let (ev1, _) = xray.inspect(logfmt, None, "app", "prod", 100);
    assert_eq!(ev1.service, "auth");
    assert_eq!(ev1.level, LogLevel::Warn);
    assert_eq!(ev1.status_code, Some(401));
    assert_eq!(ev1.latency_ms, Some(120.0));
    assert_eq!(ev1.message, "invalid creds");

    let nginx = r#"203.0.113.10 - - [25/Dec/2026:12:00:00 +0000] "GET /api/orders HTTP/1.1" 200 512 "-" "curl/8.0""#;
    let (ev2, _) = xray.inspect(nginx, None, "nginx", "prod", 100);
    assert_eq!(ev2.method.as_deref(), Some("GET"));
    assert_eq!(ev2.path.as_deref(), Some("/api/orders"));
    assert_eq!(ev2.status_code, Some(200));
    assert!(ev2.ip_hash.is_some());

    let uvicorn =
        r#"ERROR: 198.51.100.7:54321 - "POST /api/pay HTTP/1.1" 500 Internal Server Error"#;
    let (ev3, _) = xray.inspect(uvicorn, None, "fastapi", "prod", 100);
    assert_eq!(ev3.level, LogLevel::Error);
    assert_eq!(ev3.method.as_deref(), Some("POST"));
    assert_eq!(ev3.path.as_deref(), Some("/api/pay"));
    assert_eq!(ev3.status_code, Some(500));

    let broken_json = r#"{"service":"api","level":"INFO","msg":"unterminated"#;
    let (ev4, _) = xray.inspect(broken_json, None, "api", "prod", 100);
    assert!(ev4.malformed);
}

#[test]
fn test_secret_leak_radar_zero_raw_secrets_persisted() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("leaks.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(cfg.noise_paths.clone());

    let raw_jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    );
    let raw_stripe = format!("{}_{}", "sk_live", "51AbCdEfGhIjKlMnOpQrStUvWx");
    let raw_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let raw_gh = format!("{}_{}", "ghp", "1234567890abcdefghijklmnop");
    let raw_pwd = "SuperSecretP@ssw0rd!";
    let raw_bearer = "tok_abcdef1234567890xyz";

    let lines = [
        format!(r#"{{"level":"INFO","service":"auth","path":"/login","msg":"jwt={raw_jwt}"}}"#),
        format!(
            r#"{{"level":"ERROR","service":"pay","path":"/charge","msg":"stripe key {raw_stripe} failed"}}"#
        ),
        format!(
            r#"{{"level":"INFO","service":"s3","path":"/upload","msg":"aws={raw_aws} gh={raw_gh}"}}"#
        ),
        format!(
            r#"{{"level":"INFO","service":"api","path":"/me","msg":"Authorization: Bearer {raw_bearer} password={raw_pwd}"}}"#
        ),
    ];

    let mut batch = Vec::new();
    for line in &lines {
        let (ev, leaks) = xray.inspect(line, None, "api", "prod", 1_766_701_200_000);
        assert!(!leaks.is_empty(), "expected secret hit for {line}");
        batch.push(triage.triage(ev, leaks));
    }
    write_batch(&mut conn, &batch).expect("write batch");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let leak_rows = reader.list_secret_leaks(50).expect("leaks");
    assert!(leak_rows.len() >= 5);

    let all_logs = reader.search_fts("", None, None, 50).expect("logs");
    let all_bugs = reader.list_bug_incidents(50).expect("bugs");

    for secret in [
        raw_jwt.as_str(),
        raw_stripe.as_str(),
        raw_aws.as_str(),
        raw_gh.as_str(),
        raw_pwd,
        raw_bearer,
    ] {
        for row in &all_logs {
            assert!(!row.message.contains(secret), "raw secret in logs.message");
            if let Some(m) = &row.metadata_json {
                assert!(!m.contains(secret), "raw secret in logs.metadata_json");
            }
        }
        for leak in &leak_rows {
            assert!(
                !leak.redacted_sample.contains(secret),
                "raw secret in secret_leaks.redacted_sample"
            );
        }
        for bug in &all_bugs {
            assert!(
                !bug.sample_message.contains(secret),
                "raw secret in bug_incidents"
            );
        }
        let fts_hits = reader
            .search_fts(secret, None, None, 10)
            .expect("fts search");
        assert!(fts_hits.is_empty(), "raw secret indexed in FTS5");
    }
}

#[test]
fn test_deterministic_fingerprinting() {
    let (p1, h1, u1) = normalize_and_fingerprint(
        "checkout",
        "Timeout for order 99812 user 550e8400-e29b-41d4-a716-446655440000 from 10.0.0.1",
    );
    let (p2, h2, u2) = normalize_and_fingerprint(
        "checkout",
        "Timeout for order 123 user 6ba7b810-9dad-11d1-80b4-00c04fd430c8 from 192.168.1.9",
    );
    assert_eq!(p1, p2);
    assert_eq!(h1, h2);
    assert_eq!(u1, u2);
    assert!(p1.contains("<UUID>"));
    assert!(p1.contains("<IP>"));
    assert!(p1.contains("<NUM>"));
}

#[test]
fn test_noise_lane_excluded_from_logs_and_fts_but_counted_in_metrics() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("noise.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(cfg.noise_paths.clone());

    let lines = [
        r#"{"level":"INFO","service":"web","method":"GET","path":"/health","status":200,"latency_ms":2.0,"msg":"healthcheck ok"}"#,
        r#"{"level":"INFO","service":"web","method":"GET","path":"/static/app.js","status":200,"latency_ms":5.0,"msg":"asset served"}"#,
        r#"{"level":"DEBUG","service":"web","msg":"verbose loop tick"}"#,
        r#"{"level":"INFO","service":"web","method":"GET","path":"/api/products","status":200,"latency_ms":35.0,"msg":"listed products"}"#,
    ];

    let mut batch = Vec::new();
    for line in lines {
        let (ev, leaks) = xray.inspect(line, None, "web", "prod", 1_766_701_200_000);
        batch.push(triage.triage(ev, leaks));
    }
    write_batch(&mut conn, &batch).expect("write");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let stats = reader.get_summary_stats().expect("stats");
    assert_eq!(stats.total_events, 4);
    assert_eq!(stats.noise_events, 3);
    assert_eq!(stats.stored_logs, 1);

    let fts_noise = reader
        .search_fts("healthcheck", None, None, 10)
        .expect("fts");
    assert!(fts_noise.is_empty());
    let fts_keep = reader.search_fts("products", None, None, 10).expect("fts");
    assert_eq!(fts_keep.len(), 1);
}

#[test]
fn test_security_signatures_and_brute_force_bounded() {
    let xray = XRayEngine::new("salt");
    let mut triage = TriageEngine::new(vec!["/health".to_string()]);

    let sqli = r#"{"service":"api","method":"GET","path":"/users?id=1 UNION SELECT password FROM users","status":400,"ip":"1.2.3.4","msg":"bad req"}"#;
    let (ev, leaks) = xray.inspect(sqli, None, "api", "prod", 1_000);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Security);
    assert_eq!(tri.security.expect("sec").attack_type, "sqli");

    let traversal = r#"{"service":"api","method":"GET","path":"/files/../../etc/passwd","status":404,"ip":"1.2.3.4","msg":"not found"}"#;
    let (ev, leaks) = xray.inspect(traversal, None, "api", "prod", 1_100);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Security);
    assert_eq!(tri.security.expect("sec").attack_type, "path_traversal");

    let probe = r#"{"service":"web","method":"GET","path":"/.env","status":404,"ip":"5.6.7.8","msg":"not found"}"#;
    let (ev, leaks) = xray.inspect(probe, None, "web", "prod", 1_200);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Security);
    assert_eq!(tri.security.expect("sec").attack_type, "scanner_probe");

    let xss = r#"{"service":"web","method":"POST","path":"/comment","status":200,"ip":"9.9.9.9","msg":"body=<script>alert(1)</script>"}"#;
    let (ev, leaks) = xray.inspect(xss, None, "web", "prod", 1_300);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Security);
    assert_eq!(tri.security.expect("sec").attack_type, "xss");

    // Brute force: 20 x 401 from same IP within 60s
    let mut hit_brute = false;
    for i in 0..20 {
        let line = r#"{"service":"auth","method":"POST","path":"/login","status":401,"ip":"45.1.2.3","msg":"denied"}"#;
        let (ev, leaks) = xray.inspect(line, None, "auth", "prod", 10_000 + i * 500);
        let tri = triage.triage(ev, leaks);
        if tri.lane == Lane::Security
            && tri
                .security
                .as_ref()
                .is_some_and(|s| s.attack_type == "brute_force")
        {
            hit_brute = true;
        }
    }
    assert!(hit_brute, "expected brute_force trigger at 20th 401");

    // Verify bounded eviction cap
    let mut sec = SecurityDetector::new();
    for i in 0..(MAX_TRACKED_IPS + 500) {
        let line = format!(
            r#"{{"service":"auth","method":"POST","path":"/login","status":401,"ip":"10.{}.{}.{}","msg":"denied"}}"#,
            (i / 65025) % 255,
            (i / 255) % 255,
            i % 255
        );
        let (ev, _) = xray.inspect(&line, None, "auth", "prod", 50_000);
        let _ = sec.inspect(&ev);
    }
    assert!(sec.tracked_ip_count() <= MAX_TRACKED_IPS);
}

#[test]
fn test_anomaly_ewma_latency_malformed_and_novel_pattern() {
    let xray = XRayEngine::new("salt");
    let mut triage = TriageEngine::new(vec!["/health".to_string()]);

    // Baseline 15 fast 200 OK requests
    for i in 0..15 {
        let line = r#"{"service":"orders","method":"GET","path":"/api/orders","status":200,"latency_ms":45.0,"msg":"ok"}"#;
        let (ev, leaks) = xray.inspect(line, None, "orders", "prod", 10_000 + i * 1000);
        let tri = triage.triage(ev, leaks);
        assert_eq!(tri.lane, Lane::Traffic);
    }

    // Sudden 200 OK latency spike (silent degradation)
    let spike = r#"{"service":"orders","method":"GET","path":"/api/orders","status":200,"latency_ms":2400.0,"msg":"ok"}"#;
    let (ev, leaks) = xray.inspect(spike, None, "orders", "prod", 30_000);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Anomalies);
    assert_eq!(tri.anomaly.expect("anom").anomaly_kind, "latency_spike");

    // Malformed broken JSON
    let broken = r#"{"service":"orders","level":"INFO","broken"#;
    let (ev, leaks) = xray.inspect(broken, None, "orders", "prod", 31_000);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Anomalies);
    assert_eq!(tri.anomaly.expect("anom").anomaly_kind, "malformed_line");

    // Warm up service past 20 events, then emit novel WARN pattern
    for i in 0..10 {
        let line = r#"{"service":"orders","level":"INFO","msg":"heartbeat ok"}"#;
        let (ev, leaks) = xray.inspect(line, None, "orders", "prod", 32_000 + i * 100);
        let _ = triage.triage(ev, leaks);
    }
    let novel =
        r#"{"service":"orders","level":"WARN","msg":"unusual third-party schema drift detected"}"#;
    let (ev, leaks) = xray.inspect(novel, None, "orders", "prod", 34_000);
    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Anomalies);
    assert_eq!(tri.anomaly.expect("anom").anomaly_kind, "novel_pattern");
}

#[test]
fn test_blackbox_context_and_github_markdown_export() {
    let xray = XRayEngine::new("salt");
    let mut triage = TriageEngine::new(vec![]);

    let prev =
        r#"{"service":"pay","level":"WARN","path":"/api/pay","status":200,"msg":"DB pool at 98%"}"#;
    let (ev_prev, leaks_prev) = xray.inspect(prev, None, "pay", "prod", 100_000);
    let _ = triage.triage(ev_prev, leaks_prev);

    let err = r#"{"service":"pay","level":"ERROR","path":"/api/pay","status":500,"msg":"Connection closed"}"#;
    let (ev_err, leaks_err) = xray.inspect(
        err,
        Some("at charge (/app/pay.js:12)".to_string()),
        "pay",
        "prod",
        102_000,
    );
    let tri = triage.triage(ev_err, leaks_err);
    assert_eq!(tri.lane, Lane::Bugs);
    let ctx = tri.blackbox_context.expect("expected blackbox context");
    assert_eq!(ctx.len(), 1);
    assert!(ctx[0].message.contains("DB pool at 98%"));

    let md = format_github_issue_markdown(
        &tri.event.service,
        &tri.event.fingerprint,
        Some("v1.4.2"),
        12,
        &tri.event.message,
        tri.event.stacktrace.as_deref(),
        &ctx,
    );
    assert!(md.contains("v1.4.2"));
    assert!(md.contains("DB pool at 98%"));
    assert!(md.contains("at charge (/app/pay.js:12)"));
}

#[test]
fn test_sqlite_wal_and_low_ram_pragmas() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("pragmas.db");
    let cfg = test_config();
    let conn = open_writer_conn(&db_path, &cfg).expect("open writer");

    let mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .expect("journal_mode");
    let cache: i64 = conn
        .query_row("PRAGMA cache_size;", [], |r| r.get(0))
        .expect("cache_size");
    let mmap: i64 = conn
        .query_row("PRAGMA mmap_size;", [], |r| r.get(0))
        .expect("mmap_size");

    assert_eq!(mode.to_ascii_lowercase(), "wal");
    assert_eq!(cache, -4000);
    assert_eq!(mmap, 0);
}

#[test]
fn test_fts5_search_and_json_extract_validation() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("search.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    let lines = [
        r#"{"service":"checkout","level":"ERROR","path":"/pay","status":502,"provider":"stripe","order":{"tier":"vip"},"msg":"Gateway timeout NOT NEAR : error"}"#,
        r#"{"service":"checkout","level":"INFO","path":"/cart","status":200,"provider":"paypal","msg":"cart updated"}"#,
    ];
    let batch: Vec<_> = lines
        .iter()
        .map(|l| {
            let (ev, leaks) = xray.inspect(l, None, "checkout", "prod", 1_766_701_200_000);
            triage.triage(ev, leaks)
        })
        .collect();
    write_batch(&mut conn, &batch).expect("write");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    // Reserved FTS5 operators in query must never fail syntax check
    let hits = reader
        .search_fts("Gateway timeout NOT NEAR :", Some(Lane::Bugs), None, 20)
        .expect("fts query must succeed safely");
    assert_eq!(hits.len(), 1);

    let json_hits = reader
        .search_by_json_field("provider", "stripe", 10)
        .expect("json extract");
    assert_eq!(json_hits.len(), 1);

    let nested_hits = reader
        .search_by_json_field("order.tier", "vip", 10)
        .expect("nested json extract");
    assert_eq!(nested_hits.len(), 1);

    // Invalid json path injection attempt rejected
    assert!(reader
        .search_by_json_field("provider') OR 1=1--", "x", 10)
        .is_err());
}

#[tokio::test]
async fn test_async_writer_concurrent_readers_zero_busy_and_drain() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent.db");
    let mut cfg = test_config();
    cfg.batch_size = 100;
    cfg.flush_interval_ms = 25;

    let writer = AsyncWriterHandle::spawn(db_path.clone(), cfg.clone()).expect("spawn writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    let reader_path = db_path.clone();
    let reader_cfg = cfg.clone();
    let reader_thread = thread::spawn(move || {
        let reader = DbReader::open(&reader_path, &reader_cfg).expect("reader open");
        for _ in 0..40 {
            let _ = reader.search_fts("order", None, None, 20).expect("no busy");
            let _ = reader.get_summary_stats().expect("stats no busy");
        }
    });

    for i in 0..2000 {
        let line = format!(
            r#"{{"service":"orders","level":"INFO","path":"/api/orders","status":200,"latency_ms":20.0,"msg":"processed order {i}"}}"#
        );
        let (ev, leaks) = xray.inspect(&line, None, "orders", "prod", 1_766_701_200_000 + i);
        let tri = triage.triage(ev, leaks);
        writer.send(tri).await.expect("send");
    }

    let totals = writer.shutdown().await.expect("shutdown drain");
    reader_thread.join().expect("reader thread");

    assert_eq!(totals.processed, 2000);
    let reader = DbReader::open(&db_path, &cfg).expect("final reader");
    let stats = reader.get_summary_stats().expect("final stats");
    assert_eq!(stats.total_events, 2000);
    assert_eq!(stats.stored_logs, 2000);
}

#[test]
fn test_deploy_regression_attribution() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("deploy.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    record_deploy(
        &conn,
        &DeployMarker {
            service: "checkout-api".to_string(),
            version: "v1.4.2".to_string(),
            ts_ms: 1_000_000,
            notes: Some("release payments".to_string()),
        },
    )
    .expect("deploy marker");

    let err = r#"{"service":"checkout-api","level":"ERROR","path":"/pay","status":500,"msg":"Null promo code"}"#;
    let (ev, leaks) = xray.inspect(err, None, "checkout-api", "prod", 1_005_000);
    let tri = triage.triage(ev, leaks);
    write_batch(&mut conn, &[tri]).expect("write");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let bugs = reader.list_bug_incidents(10).expect("bugs");
    assert_eq!(bugs.len(), 1);
    assert_eq!(bugs[0].first_deploy_version.as_deref(), Some("v1.4.2"));
}

#[test]
fn test_forensic_diff_databases() {
    let dir = tempdir().expect("tempdir");
    let old_db = dir.path().join("day1.db");
    let new_db = dir.path().join("day2.db");
    let cfg = test_config();
    let xray = XRayEngine::new(&cfg.ip_salt);

    // Day 1: 1 old bug (resolved on day 2), 1 persistent bug (x2), fast latency (50ms)
    {
        let mut conn = open_writer_conn(&old_db, &cfg).expect("old writer");
        let mut triage = TriageEngine::new(vec![]);
        let lines = [
            r#"{"service":"api","level":"ERROR","msg":"legacy xml parse error"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"INFO","path":"/items","status":200,"latency_ms":50.0,"msg":"ok"}"#,
        ];
        let batch: Vec<_> = lines
            .iter()
            .map(|l| {
                let (ev, leaks) = xray.inspect(l, None, "api", "prod", 1_000_000);
                triage.triage(ev, leaks)
            })
            .collect();
        write_batch(&mut conn, &batch).expect("write old");
    }

    // Day 2: new bug + worsened bug (x5) + secret leak + slow latency (250ms)
    {
        let mut conn = open_writer_conn(&new_db, &cfg).expect("new writer");
        let mut triage = TriageEngine::new(vec![]);
        let synthetic_stripe = format!("{}_{}", "sk_live", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let leak_line = format!(
            r#"{{"service":"api","level":"INFO","path":"/auth","msg":"token={synthetic_stripe}"}}"#
        );
        let lines = [
            r#"{"service":"api","level":"ERROR","msg":"new stripe webhook crash"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"ERROR","msg":"db deadlock on orders"}"#,
            r#"{"service":"api","level":"INFO","path":"/items","status":200,"latency_ms":250.0,"msg":"slow"}"#,
            leak_line.as_str(),
        ];
        let batch: Vec<_> = lines
            .iter()
            .map(|l| {
                let (ev, leaks) = xray.inspect(l, None, "api", "prod", 2_000_000);
                triage.triage(ev, leaks)
            })
            .collect();
        write_batch(&mut conn, &batch).expect("write new");
    }

    let report = diff_databases(&old_db, &new_db).expect("diff");
    assert_eq!(report.new_bugs.len(), 1);
    assert!(report.new_bugs[0].sample_message.contains("stripe webhook"));
    assert_eq!(report.resolved_bugs.len(), 1);
    assert!(report.resolved_bugs[0]
        .sample_message
        .contains("legacy xml"));
    assert_eq!(report.worsened_bugs.len(), 1);
    assert_eq!(report.worsened_bugs[0].old_occurrences, 2);
    assert_eq!(report.worsened_bugs[0].new_occurrences, 5);
    assert_eq!(report.leaks_delta, 1);
    assert_eq!(report.latency_regressions.len(), 1);
    assert_eq!(report.latency_regressions[0].service, "api");
}

#[test]
fn test_cli_scan_and_diff_end_to_end() {
    let dir = tempdir().expect("tempdir");
    let log1 = dir.path().join("day1.log");
    let log2 = dir.path().join("day2.log");
    let db1 = dir.path().join("day1.db");
    let db2 = dir.path().join("day2.db");

    fs::write(
        &log1,
        concat!(
            "{\"level\":\"INFO\",\"service\":\"web\",\"path\":\"/health\",\"status\":200,\"latency_ms\":1,\"msg\":\"ok\"}\n",
            "{\"level\":\"INFO\",\"service\":\"web\",\"path\":\"/home\",\"status\":200,\"latency_ms\":30,\"msg\":\"home\"}\n",
            "{\"level\":\"ERROR\",\"service\":\"web\",\"path\":\"/old\",\"status\":500,\"msg\":\"old bug\"}\n",
        ),
    )
    .expect("write log1");

    fs::write(
        &log2,
        concat!(
            "{\"level\":\"INFO\",\"service\":\"web\",\"path\":\"/health\",\"status\":200,\"latency_ms\":1,\"msg\":\"ok\"}\n",
            "{\"level\":\"INFO\",\"service\":\"web\",\"path\":\"/home\",\"status\":200,\"latency_ms\":35,\"msg\":\"home\"}\n",
            "{\"level\":\"ERROR\",\"service\":\"web\",\"path\":\"/new\",\"status\":500,\"msg\":\"new crash\"}\n",
            "{\"level\":\"WARN\",\"service\":\"web\",\"path\":\"/.env\",\"status\":404,\"ip\":\"1.1.1.1\",\"msg\":\"probe\"}\n",
        ),
    )
    .expect("write log2");

    let cfg = test_config();
    let r1 = run_scan_file(&log1, Some(db1.clone()), "web", "prod", &cfg).expect("scan1");
    let r2 = run_scan_file(&log2, Some(db2.clone()), "web", "prod", &cfg).expect("scan2");

    assert_eq!(r1.noise_events, 1);
    assert_eq!(r1.bug_incidents, 1);
    assert_eq!(r2.security_events, 1);

    let bin = env!("CARGO_BIN_EXE_pulselog");
    let output = Command::new(bin)
        .args(["diff", db1.to_str().expect("p1"), db2.to_str().expect("p2")])
        .output()
        .expect("run pulselog diff");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PulseLog Forensic Diff"));
    assert!(stdout.contains("New      : 1"));
    assert!(stdout.contains("Resolved : 1"));
}

#[test]
fn test_security_burst_collapses_in_same_minute_bucket() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("sec_collapse.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    let mut batch = Vec::new();
    for i in 0..5 {
        let line = r#"{"service":"web","method":"GET","path":"/.env","status":404,"ip":"8.8.8.8","msg":"probe"}"#;
        let (ev, leaks) = xray.inspect(line, None, "web", "prod", 1_766_701_200_000 + i * 1000);
        batch.push(triage.triage(ev, leaks));
    }
    write_batch(&mut conn, &batch).expect("write");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let rows = reader.list_security_events(10).expect("sec rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].occurrences, 5);
}

#[test]
fn test_secret_leak_empty_path_upserts_cleanly() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("leak_upsert.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    let synthetic_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let line = format!(r#"{{"service":"worker","level":"INFO","msg":"aws={synthetic_aws}"}}"#);
    let mut batch = Vec::new();
    for i in 0..3 {
        let (ev, leaks) = xray.inspect(&line, None, "worker", "prod", 1_766_701_200_000 + i * 100);
        batch.push(triage.triage(ev, leaks));
    }
    write_batch(&mut conn, &batch).expect("write");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let rows = reader.list_secret_leaks(10).expect("leaks");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].occurrences, 3);
    assert_eq!(rows[0].path, "");
}

#[test]
fn test_anomaly_service_counts_bounded_eviction() {
    let xray = XRayEngine::new("salt");
    let mut detector = AnomalyDetector::new();

    for i in 0..(MAX_TRACKED_SERVICES + 300) {
        let line = format!(r#"{{"service":"svc-{i}","level":"INFO","msg":"tick"}}"#);
        let (ev, _) = xray.inspect(&line, None, "fallback", "prod", 1_000 + i as i64);
        let _ = detector.inspect(&ev);
    }

    assert!(detector.tracked_service_count() <= MAX_TRACKED_SERVICES);
}

#[test]
fn test_deploy_attribution_mixed_timestamps_in_single_batch() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("deploy_mixed.db");
    let cfg = test_config();
    let mut conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let xray = XRayEngine::new(&cfg.ip_salt);
    let mut triage = TriageEngine::new(vec![]);

    record_deploy(
        &conn,
        &DeployMarker {
            service: "api".to_string(),
            version: "v1.0".to_string(),
            ts_ms: 1_000,
            notes: None,
        },
    )
    .expect("deploy v1.0");
    record_deploy(
        &conn,
        &DeployMarker {
            service: "api".to_string(),
            version: "v2.0".to_string(),
            ts_ms: 2_000,
            notes: None,
        },
    )
    .expect("deploy v2.0");

    let events = [
        (
            r#"{"service":"api","level":"ERROR","msg":"bug before any deploy"}"#,
            500,
        ),
        (
            r#"{"service":"api","level":"ERROR","msg":"bug during v1 release"}"#,
            1_500,
        ),
        (
            r#"{"service":"api","level":"ERROR","msg":"bug during v2 release"}"#,
            2_500,
        ),
    ];

    let batch: Vec<_> = events
        .iter()
        .map(|(line, ts)| {
            let (ev, leaks) = xray.inspect(line, None, "api", "prod", *ts);
            triage.triage(ev, leaks)
        })
        .collect();
    write_batch(&mut conn, &batch).expect("write single mixed batch");

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let bugs = reader.list_bug_incidents(10).expect("bugs");
    assert_eq!(bugs.len(), 3);

    let find_version = |needle: &str| {
        bugs.iter()
            .find(|b| b.sample_message.contains(needle))
            .expect("bug exists")
            .first_deploy_version
            .clone()
    };

    assert_eq!(find_version("before any deploy"), None);
    assert_eq!(find_version("during v1 release").as_deref(), Some("v1.0"));
    assert_eq!(find_version("during v2 release").as_deref(), Some("v2.0"));
}

#[test]
fn test_explain_query_plan_no_temp_btree_on_top_k() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("explain.db");
    let cfg = test_config();
    let _conn = open_writer_conn(&db_path, &cfg).expect("writer");
    let reader = DbReader::open(&db_path, &cfg).expect("reader");

    let queries = [
        "SELECT fingerprint FROM bug_incidents ORDER BY occurrences DESC, last_seen_ms DESC LIMIT 10",
        "SELECT id FROM security_events ORDER BY occurrences DESC, last_seen_ms DESC LIMIT 10",
        "SELECT id FROM secret_leaks ORDER BY occurrences DESC, last_seen_ms DESC LIMIT 10",
    ];

    for sql in queries {
        let eqp = format!("EXPLAIN QUERY PLAN {sql}");
        let mut stmt = reader.conn().prepare(&eqp).expect("prepare eqp");
        let details: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .expect("query eqp")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect eqp");
        for detail in &details {
            assert!(
                !detail.to_ascii_uppercase().contains("TEMP B-TREE"),
                "unexpected TEMP B-TREE for `{sql}`: {detail}"
            );
        }
    }
}

#[test]
fn test_utf8_bom_json_line_parsed_cleanly() {
    let xray = XRayEngine::new("salt");
    let mut triage = TriageEngine::new(vec!["/health".to_string()]);
    let line = "\u{FEFF}{\"level\":\"INFO\",\"service\":\"shop\",\"path\":\"/health\",\"status\":200,\"latency_ms\":1.2,\"msg\":\"ok\"}";

    let (ev, leaks) = xray.inspect(line, None, "shop", "prod", 1_000);
    assert!(!ev.malformed);
    assert_eq!(ev.path.as_deref(), Some("/health"));
    assert_eq!(ev.status_code, Some(200));

    let tri = triage.triage(ev, leaks);
    assert_eq!(tri.lane, Lane::Noise);
}
