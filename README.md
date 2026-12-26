# PulseLog

[![CI](https://github.com/JhonanF/PulseLog/actions/workflows/ci.yml/badge.svg)](https://github.com/JhonanF/PulseLog/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-000000?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL%20%2B%20FTS5-003B57?style=flat-square&logo=sqlite)](https://www.sqlite.org/fts5.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)

Single-binary Rust log triage and observability engine backed by daily SQLite WAL + FTS5 files, with an embedded React 19 forensic web console, real-time SSE Live Tail, and signed Telegram / Discord / Webhook alerts.

---

## Quickstart

### From Source

```bash
cd frontend && npm ci && npm run build
cd ../backend && cargo build --release
./target/release/pulselog serve --demo
```

### With Docker Compose

```bash
export PULSELOG_ADMIN_KEY="pl_live_$(openssl rand -hex 24)"
docker compose up -d
```

> Both modes bind to `127.0.0.1:8080` by default so the console is never exposed publicly. For remote VPS access, connect via SSH tunnel (`ssh -N -L 8080:127.0.0.1:8080 user@vps`) or Tailscale. Use `--no-ui` for API-only mode.

### CLI Workflows (Zero Open Ports)

```bash
docker logs -f my-app | ./target/release/pulselog watch --service my-app
./target/release/pulselog watch /var/log/nginx/access.log --service nginx
./target/release/pulselog scan app.log --service api
./target/release/pulselog mark-deploy --service api --version v1.4.2
./target/release/pulselog diff ./data/pulselog_2026-12-25.db ./data/pulselog_2026-12-26.db
```

---

## Architecture

```mermaid
flowchart LR
    A["Sources (stdin / file / HTTP / SDKs)"] --> B["Multiline Assembler & ANSI/BOM Strip"]
    B --> C["Cascade Parser (JSON / Nginx / Uvicorn / Logfmt / Text)"]
    C --> D["Secret Redactor & Daily IP Hash"]
    D --> E["5-Lane Triage Engine"]
    E --> F["Bounded Single-Writer (sync_channel)"]
    E --> G["Live Tail (SSE) & Alerts (TG / Discord / HMAC)"]
    F --> H["Daily SQLite (.db WAL + FTS5)"]
    H --> I["Embedded Web UI (React 19 + TS) & Exports"]
    H --> J["Forensic Diff (ATTACH DATABASE)"]
```

### 5-Lane Triage

| Lane | Matches | Storage |
| :--- | :--- | :--- |
| `NOISE` | `/health`, static assets (`2xx`/`3xx`), `DEBUG` | Counted in `metrics_1m` only (excluded from FTS5) |
| `TRAFFIC` | Normal requests and operational logs | `logs` + `logs_fts` |
| `BUGS` | `5xx`, `ERROR`/`FATAL`, stacktraces | `bug_incidents` (fingerprinted + deduplicated) |
| `SECURITY` | SQLi, traversal, `/.env` / `wp-admin` probes, XSS, brute force, `429` | `security_events` (grouped by daily salted IP hash) |
| `ANOMALIES` | EWMA latency spikes, malformed lines, novel patterns | `anomalies` |

---

## Tech Stack & Design Decisions

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| Core Runtime | Rust + Tokio (2 worker threads) | Predictable latency, zero GC pauses, single stripped binary |
| HTTP & Realtime | `axum 0.8`, `tower-http`, SSE (`broadcast`) | Gzip ingestion, scoped auth, real-time Live Tail without polling |
| Storage & Search | SQLite (`rusqlite` bundled, WAL + FTS5) | Portable daily `.db` files, external-content FTS5, B-Tree Top-K indexes |
| Security & Alerts | `sha2`, `hmac`, `subtle`, `reqwest` (rustls) | Constant-time API keys, HMAC-SHA256 webhooks, DNS-checked SSRF guard |
| Exports | `rayon`, `csv`, `zip` (RAII disk spool) | Constant-RAM streaming NDJSON, CSV, and deflated ZIP exports |
| Web Console | React 19 + TypeScript Strict + Tailwind v4 | Embedded inside the binary via `rust-embed` |
| SDKs | `sdks/nextjs-middleware.ts`, `sdks/fastapi-middleware.py` | Bounded micro-batching with short timeouts and fail-open drop |

---

## Benchmarks

Reproducible end-to-end pipeline benchmark (JSON parse + secret scan + 5-lane triage + SQLite WAL/FTS5 write + 100 FTS5 queries):

```bash
cd backend
cargo run --release --example bench -- --counts 100000,1000000
# Optional 5M stress run:
cargo run --release --example bench -- --counts 100000,1000000,5000000
```

Measured reference run (full pipeline including FTS5 indexing and `wal_checkpoint(TRUNCATE)`):

| Logs | Elapsed | Throughput | Noise Filtered | Indexed Rows | SQLite DB Size | FTS5 p50 | FTS5 p95 | FTS5 p99 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100,000 | 10.03s | 9,968 logs/s | 45.0% | 55,000 | 19.38 MB | 23.51 ms | 52.18 ms | 56.58 ms |
| 1,000,000 | 110.35s | 9,062 logs/s | 45.0% | 550,000 | 188.20 MB | 166.31 ms | 294.35 ms | 299.41 ms |

> Throughput and latency vary by CPU, disk I/O, and workload mix. Daily `.db` rotation keeps active per-day databases compact.

---

## Verification

```bash
cd frontend && npx tsc --noEmit && npm run build
cd ../backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

---

## Roadmap

- [x] **Phase 1:** Core engine, secret redaction, 5-lane triage, daily SQLite WAL + FTS5, forensic diff, and CLI (`scan` / `watch` / `diff` / `mark-deploy`).
- [x] **Phase 2:** HTTP server (`axum 0.8`), gzip ingestion, scoped API keys, parameterized query parser (`meta.*`), composite cursor pagination, and streaming exports (NDJSON / CSV / ZIP).
- [x] **Phase 3:** Live Tail SSE, Push-First alerts (Telegram / Discord / HMAC webhooks + SSRF guard), Daily Digest, and batched TTL retention.
- [x] **Phase 4:** Embedded React 19 + TypeScript Strict + Tailwind v4 forensic UI (`rust-embed`), `--demo` / `--no-ui` flags, and Next.js / FastAPI micro-batching SDKs.
- [x] **Phase 5:** Reproducible benchmarks (`bench` example), multi-stage `Dockerfile` + `docker-compose.yml`, and GitHub Actions CI.

---

## License

[MIT](./LICENSE) © 2026 JhonanF
