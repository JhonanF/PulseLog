# PulseLog

[![Rust](https://img.shields.io/badge/Rust-1.82%2B-000000?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL%20%2B%20FTS5-003B57?style=flat-square&logo=sqlite)](https://www.sqlite.org/fts5.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)

Single-binary Rust log triage and observability engine backed by daily SQLite WAL + FTS5 files. Zero external services, bounded memory footprint, and drop-in usage for any container, service, or raw log file.

---

## Quickstart

Build the release binary:

```bash
cd backend
cargo build --release
```

Watch live logs (pipe or file tail):

```bash
docker logs -f my-app | ./target/release/pulselog watch --service my-app
./target/release/pulselog watch /var/log/nginx/access.log --service nginx
```

Scan a log file into a clean `.db`:

```bash
./target/release/pulselog scan app.log --service api
```

Track deploys and compare days:

```bash
./target/release/pulselog mark-deploy --service api --version v1.4.2
./target/release/pulselog diff ./data/pulselog_2026-12-25.db ./data/pulselog_2026-12-26.db
```

---

## Architecture

```mermaid
flowchart LR
    A["Input Stream (stdin / file)"] --> B["Multiline Assembler & ANSI/BOM Strip"]
    B --> C["Cascade Parser (JSON / Nginx / Uvicorn / Logfmt / Text)"]
    C --> D["Secret Redactor & Daily IP Hash"]
    D --> E["5-Lane Triage Engine"]
    E --> F["Bounded Single-Writer (sync_channel)"]
    E --> G["Live Alerts (HIGH / CRITICAL)"]
    F --> H["Daily SQLite (.db WAL + FTS5)"]
    H --> I["Forensic Diff (ATTACH DATABASE)"]
```

### 5-Lane Triage

| Lane | Matches | Storage |
| :--- | :--- | :--- |
| `NOISE` | `/health`, static assets (`2xx`/`3xx`), `DEBUG` | Counted in `metrics_1m` only (excluded from FTS5) |
| `TRAFFIC` | Normal requests and operational logs | `logs` + `logs_fts` |
| `BUGS` | `5xx`, `ERROR`/`FATAL`, stacktraces | `bug_incidents` (fingerprinted + deduplicated) |
| `SECURITY` | SQLi, traversal, `/.env` probes, XSS, brute force, `429` | `security_events` (grouped by IP hash) |
| `ANOMALIES` | EWMA latency spikes, malformed lines, novel patterns | `anomalies` |

---

## Tech Stack & Design Decisions

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| Core Runtime | Rust + Tokio (2 worker threads) | Predictable latency, zero GC pauses, single stripped binary |
| Storage & Search | SQLite (`rusqlite` bundled, WAL + FTS5) | Portable daily `.db` files, external-content FTS5, B-Tree Top-K indexes |
| Concurrency | Dedicated writer thread + `READ_ONLY` readers | Eliminates `SQLITE_BUSY` with zero polling (`recv_timeout`) |
| Parsing & Security | `regex` (`OnceLock`), `sha2`, `hex`, `serde_json` | Pre-persistence secret redaction, daily-salted IP hashing, deterministic fingerprints |
| CLI | `clap` v4 | Self-contained `scan`, `watch`, `diff`, and `mark-deploy` subcommands |
| Verification | `cargo fmt`, `clippy -D warnings`, `tempfile` | 22 integration tests including `EXPLAIN QUERY PLAN` and concurrent R/W checks |

---

## Key Capabilities

- **Multiline auto-parser:** Handles JSON/Pino, Nginx/Apache, Uvicorn, Logfmt, and free text — assembles Python, Node.js, Go, and Rust stacktraces with hard per-line and stacktrace size caps.
- **Secret Leak Radar:** Detects and redacts JWTs, Stripe, AWS, GitHub tokens, `Bearer` tokens, `Authorization` headers, and password/key pairs before anything touches disk.
- **Deploy regression attribution & Blackbox context:** `mark-deploy` tags newly introduced bugs with the release version (via binary search on deploy timestamps) and stores preceding ±5s events for GitHub Issue export.
- **Forensic daily diff:** `pulselog diff day1.db day2.db` uses SQLite `ATTACH DATABASE` to surface new, resolved, and worsened bugs, security/leak deltas, and latency regressions.

---

## Verification

```bash
cd backend
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## Roadmap

- [x] **Phase 1:** Core engine, secret redaction, 5-lane triage, daily SQLite WAL + FTS5, forensic diff, and CLI (`scan` / `watch` / `diff` / `mark-deploy`).
- [ ] **Phase 2:** HTTP server (`axum 0.8`), gzip ingestion, API keys, parameterized query parser, and streaming exports (NDJSON / CSV / ZIP).
- [ ] **Phase 3:** Live Tail SSE, Push-First alerts (Telegram / Discord / HMAC webhooks), Daily Digest, and TTL retention.
- [ ] **Phase 4:** Embedded React 19 + TypeScript forensic UI, `--demo` mode, and Next.js / FastAPI SDKs.
- [ ] **Phase 5:** Multi-scale benchmarks (`100K` / `1M` / `5M`), Docker image, and GitHub Actions CI.

---

## License

[MIT](./LICENSE) © 2026 JhonanF
