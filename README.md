# PulseLog

Ultra-lightweight single-binary Rust log triage & observability engine powered by SQLite WAL + FTS5. Auto-parses multiline logs, filters noise, detects attacks, secret leaks & deploy regressions, and diffs production days in milliseconds.

> **Status:** Phase 1 complete (Rust core engine, X-Ray parser, 5-lane triage, daily SQLite WAL + FTS5 storage, forensic diff & CLI).

---

## Why PulseLog?

- **Zero-code adoption:** Pipe any container/app output (`docker logs -f app | pulselog watch`) or scan historical `.log` files in seconds.
- **No heavy stack:** No JVM, no Elasticsearch cluster, no separate database server. Everything runs in a single Rust binary backed by daily portable SQLite `.db` files with WAL + FTS5.
- **Built-in signal over noise:** Discards repetitive healthchecks/static assets before indexing, collapses repeated errors by fingerprint, catches security probes & secret leaks, and tags new bugs introduced after a deploy.
- **Bounded memory design:** Every in-memory detector uses hard caps (`Arc<str>` keys, FIFO eviction, bounded channels) and conservative SQLite pragmas (`cache_size = -4000` writer / `-2000` reader, `mmap_size = 0`, `temp_store = FILE`).

---

## Phase 1 Features (Implemented)

- **X-Ray Auto-Parser (`backend/src/xray/`):**
  - Strips ANSI escape codes and leading UTF-8 BOM (`\u{FEFF}`).
  - Assembles multiline stacktraces (Python, Node.js, Go, Rust, Java) with hard memory caps (`64 KB`/line, `32 KB`/stacktrace).
  - Cascade format detection: JSON / Pino, Nginx / Apache combined access logs, Uvicorn / FastAPI, Logfmt, and free text / syslog (flags broken JSON & binary garbage).
- **Secret Leak Radar:**
  - Scans and redacts JWTs, Stripe keys (`sk_live_`/`rk_live_`), AWS keys (`AKIA...`), GitHub tokens (`ghp_`/`github_pat_`), `Bearer` tokens, `Authorization` headers, and key-value secrets (`password`, `api_key`, `secret`) **before** touching SQLite or FTS5.
  - Hashes IPs with a daily salt (`hash_ip`) to group brute-force attacks without persisting raw IP addresses.
- **5-Lane Deterministic Triage (`backend/src/triage/`):**
  - `NOISE` — `/health`, static assets `2xx/3xx`, and `DEBUG` logs excluded from `logs`/`logs_fts` (still counted in `metrics_1m`).
  - `SECURITY` — SQLi, path traversal, scanner probes (`/.env`, `/wp-admin`, etc.), XSS, brute-force `401/403`, and `429` rate abuse with bounded IP tracking (`MAX_TRACKED_IPS = 10,000`).
  - `BUGS` — `5xx`, `ERROR`/`FATAL`, and stacktraces normalized into deterministic SHA-256 fingerprints with Blackbox ±5s pre-incident context and GitHub Issue Markdown formatting.
  - `ANOMALIES` — EWMA latency spikes on `2xx/3xx` (silent degradation), malformed/corrupt lines, and novel `WARN+` patterns after warmup.
  - `TRAFFIC` — clean operational events indexed in SQLite + FTS5.
- **Daily SQLite WAL + FTS5 Storage (`backend/src/db/`):**
  - External-content FTS5 index covering only `message`, `path`, and `service` (keeps index compact).
  - Covering B-Tree indexes for Top-K tables (`idx_bugs_top`, `idx_sec_top`, `idx_leaks_top`) verified with `EXPLAIN QUERY PLAN` (zero `TEMP B-TREE`).
  - Single-writer dedicated OS thread (`std::sync::mpsc::sync_channel` with `recv_timeout`, zero busy-polling) and concurrent `READ_ONLY` readers with `progress_handler` query timeout.
  - Dynamic JSON metadata lookup (`search_by_json_field`) with strict path validation (`^[a-zA-Z0-9_.]+$`).
  - Exact timestamp-aware deploy regression attribution via binary search (`partition_point`).
- **Forensic Diff (`pulselog diff`):**
  - Compares two daily `.db` files via SQLite `ATTACH DATABASE` to report new bugs, resolved bugs, worsened bugs (`>+50%`), security/leak deltas, and latency regressions (`>+25%`).

---

## CLI Usage

Build the release binary:

```bash
cd backend
cargo build --release
```

### Scan a log file into a clean `.db`

```bash
./target/release/pulselog scan server.log --service checkout-api --env prod
# or specify an explicit output file:
./target/release/pulselog scan server.log --db ./data/day1.db --service checkout-api
```

### Watch live logs (`stdin` pipe or file tail)

```bash
# Pipe mode (Docker, Node, Python, Go, etc.)
docker logs -f my-api | ./target/release/pulselog watch --service my-api

# File tail mode (handles log rotation/truncation)
./target/release/pulselog watch /var/log/nginx/access.log --service nginx
```

Emits immediate **Bat-Signal** alerts on stdout only for actionable `HIGH`/`CRITICAL` findings (secret leaks, high/critical security attacks, new unique bug fingerprints, high anomalies).

### Record a deployment marker

```bash
./target/release/pulselog mark-deploy --service checkout-api --version v1.4.2 --notes "payments refactor"
```

### Forensic diff between two days

```bash
./target/release/pulselog diff ./data/pulselog_2026-12-25.db ./data/pulselog_2026-12-26.db
```

---

## Initial Phase 1 Measurement (Windows, Release Build)

Measured locally on a synthetic **100,000-line** mixed JSON log file (`60%` `/health` noise, `30%` traffic, `5%` `502` errors, `5%` `/.env` probes across 250 IPs):

| Metric | Measured Value |
| :--- | :--- |
| Release binary size (`lto`, `strip`, `opt-level = "s"`) | `3.29 MB` |
| Processing time (100K logs: X-Ray + Triage + WAL + FTS5) | `6.09 s` (~`16,400` logs/s) |
| Peak private memory (`PrivateMemorySize64`) | `8.68 MB` |
| Peak working set (`PeakWorkingSet64`, incl. OS DLLs) | `15.29 MB` |
| Input log vs final `.db` (FTS5 + B-Tree indexes) | `11.05 MB` → `11.00 MB` |

> **Note:** Memory usage varies by workload, OS, and enabled features. Full reproducible multi-scale benchmarks (`100K` / `1M` / `5M`) will be added in Phase 5.

---

## Tests

```bash
cd backend
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Current suite: **22 integration tests** covering multiline assembly, parser cascade, UTF-8 BOM, zero-raw-secret persistence, fingerprinting, noise filtering, security signatures & brute-force eviction, EWMA anomalies, Blackbox Markdown export, WAL/low-RAM pragmas, FTS5 & `json_extract` safety, `EXPLAIN QUERY PLAN` Top-K checks, concurrent writer/reader stress without `SQLITE_BUSY`, multi-deploy attribution, forensic diff, and CLI end-to-end verification.

---

## Roadmap

- [x] **Phase 1:** X-Ray parser, Secret Leak Radar, 5-lane triage, daily SQLite WAL + FTS5, forensic diff, CLI (`scan` / `watch` / `diff` / `mark-deploy`).
- [ ] **Phase 2:** HTTP server (`axum 0.8`), `POST /api/v1/ingest` (gzip + backpressure), API Keys (SHA-256 + `subtle::ConstantTimeEq`), parameterized Query Parser AST, composite cursor pagination, and streaming exports (NDJSON / CSV / ZIP).
- [ ] **Phase 3:** Live Tail SSE, webhook/Telegram/Discord Push-First alerts with HMAC-SHA256 & SSRF protection, Daily Digest, and batched TTL retention.
- [ ] **Phase 4:** Embedded React 19 + TypeScript Strict + Tailwind v4 forensic web UI (`rust-embed`), `--demo` mode, and Next.js / FastAPI micro-batching SDKs.
- [ ] **Phase 5:** Reproducible `bench/generate_logs.rs` (`100K`/`1M`/`5M`), multi-stage Docker image, GitHub Actions CI, and Spanish docs (`README.es.md`).

---

## License

[MIT](./LICENSE) © 2026 JhonanF
