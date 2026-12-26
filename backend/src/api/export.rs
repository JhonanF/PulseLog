use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use rand::RngCore;
use rayon::prelude::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::api::{authenticate, ApiError, AppState};
use crate::config::PulseConfig;
use crate::db::{shrink_memory, DbReader, LogRow};
use crate::query::{decode_cursor, parse_query, QueryAst};
use crate::security::ApiScope;

const EXPORT_CHUNK_ROWS: usize = 500;
const EXPORT_CHANNEL_CAPACITY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Ndjson,
    Csv,
    Zip,
}

impl ExportFormat {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ndjson" => Some(ExportFormat::Ndjson),
            "csv" => Some(ExportFormat::Csv),
            "zip" => Some(ExportFormat::Zip),
            _ => None,
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            ExportFormat::Ndjson => "application/x-ndjson",
            ExportFormat::Csv => "text/csv; charset=utf-8",
            ExportFormat::Zip => "application/zip",
        }
    }

    fn filename(self) -> &'static str {
        match self {
            ExportFormat::Ndjson => "pulselog_export.ndjson",
            ExportFormat::Csv => "pulselog_export.csv",
            ExportFormat::Zip => "pulselog_export.zip",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
    pub dedup: Option<bool>,
    pub q: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
}

struct BoundedDedup {
    seen: HashSet<u64>,
    order: VecDeque<u64>,
    cap: usize,
}

impl BoundedDedup {
    fn new(cap: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn allow(&mut self, row: &LogRow) -> bool {
        let h = row_hash_u64(row);
        if self.seen.contains(&h) {
            return false;
        }
        while self.seen.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(h);
        self.order.push_back(h);
        true
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ExportJob {
    db_path: PathBuf,
    cfg: PulseConfig,
    format: ExportFormat,
    dedup: bool,
    ast: QueryAst,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
}

pub async fn export_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;

    let format =
        ExportFormat::parse(params.format.as_deref().unwrap_or("ndjson")).ok_or_else(|| {
            ApiError::BadRequest("format must be one of: ndjson, csv, zip".to_string())
        })?;
    let job = ExportJob {
        db_path: state.db_path.clone(),
        cfg: state.config.clone(),
        format,
        dedup: params.dedup.unwrap_or(false),
        ast: parse_query(params.q.as_deref().unwrap_or("")),
        from_ms: params.from,
        to_ms: params.to,
    };

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(EXPORT_CHANNEL_CAPACITY);

    tokio::task::spawn_blocking(move || {
        if let Err(err) = run_export_stream(job, tx.clone()) {
            let _ = tx.blocking_send(Err(err));
        }
    });

    let stream = ReceiverStream::new(rx);
    let disposition = format!("attachment; filename=\"{}\"", format.filename());

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, format.content_type())
        .header(header::CONTENT_DISPOSITION, disposition)
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError::Internal(e.to_string()))
}

struct TempZipSpool {
    path: PathBuf,
    file: File,
}

impl TempZipSpool {
    fn create() -> io::Result<Self> {
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!("pulselog_export_{}.zip", hex::encode(nonce)));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self { path, file })
    }
}

impl Drop for TempZipSpool {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn stream_zip(
    reader: &DbReader,
    job: &ExportJob,
    cursor: &mut Option<(i64, i64)>,
    mut dedup: Option<&mut BoundedDedup>,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
) -> io::Result<()> {
    let mut spool = TempZipSpool::create()?;
    {
        let mut zip = ZipWriter::new(&mut spool.file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("logs.ndjson", options)
            .map_err(io::Error::other)?;

        loop {
            let page = reader
                .query_logs(&job.ast, job.from_ms, job.to_ms, *cursor, EXPORT_CHUNK_ROWS)
                .map_err(io::Error::other)?;
            if page.items.is_empty() {
                break;
            }
            let rows = filter_dedup(page.items, dedup.as_deref_mut());
            let formatted = format_ndjson_chunk(&rows);
            for line in formatted {
                zip.write_all(line.as_bytes())?;
                zip.write_all(b"\n")?;
            }
            *cursor = page.next_cursor.as_deref().and_then(decode_cursor);
            if cursor.is_none() {
                break;
            }
        }
        zip.finish().map_err(io::Error::other)?;
    }

    spool.file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = spool.file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        tx.blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
    }
    Ok(())
}

fn run_export_stream(job: ExportJob, tx: mpsc::Sender<Result<Bytes, io::Error>>) -> io::Result<()> {
    let reader = DbReader::open(&job.db_path, &job.cfg).map_err(io::Error::other)?;
    let mut dedup_filter = job
        .dedup
        .then(|| BoundedDedup::new(job.cfg.export_dedup_cap));
    let mut cursor: Option<(i64, i64)> = None;

    let result = match job.format {
        ExportFormat::Ndjson => stream_ndjson(
            &reader,
            &job.ast,
            job.from_ms,
            job.to_ms,
            &mut cursor,
            dedup_filter.as_mut(),
            &tx,
        ),
        ExportFormat::Csv => {
            let mut out = ChannelWriter { tx };
            stream_csv(
                &reader,
                &job.ast,
                job.from_ms,
                job.to_ms,
                &mut cursor,
                dedup_filter.as_mut(),
                &mut out,
            )
        }
        ExportFormat::Zip => stream_zip(&reader, &job, &mut cursor, dedup_filter.as_mut(), &tx),
    };

    let _ = shrink_memory(reader.conn());
    result
}

fn stream_ndjson(
    reader: &DbReader,
    ast: &QueryAst,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    cursor: &mut Option<(i64, i64)>,
    mut dedup: Option<&mut BoundedDedup>,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
) -> io::Result<()> {
    loop {
        let page = reader
            .query_logs(ast, from_ms, to_ms, *cursor, EXPORT_CHUNK_ROWS)
            .map_err(io::Error::other)?;
        if page.items.is_empty() {
            break;
        }
        let rows = filter_dedup(page.items, dedup.as_deref_mut());
        if !rows.is_empty() {
            let lines = format_ndjson_chunk(&rows);
            let mut chunk = String::with_capacity(lines.len() * 128);
            for line in lines {
                chunk.push_str(&line);
                chunk.push('\n');
            }
            tx.blocking_send(Ok(Bytes::from(chunk)))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
        }
        *cursor = page.next_cursor.as_deref().and_then(decode_cursor);
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

fn stream_csv(
    reader: &DbReader,
    ast: &QueryAst,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    cursor: &mut Option<(i64, i64)>,
    mut dedup: Option<&mut BoundedDedup>,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut writer = csv::WriterBuilder::new().from_writer(out);
    writer.write_record([
        "id",
        "ts_ms",
        "service",
        "env",
        "lane",
        "level",
        "method",
        "path",
        "status_code",
        "latency_ms",
        "trace_id",
        "fingerprint",
        "message",
    ])?;

    loop {
        let page = reader
            .query_logs(ast, from_ms, to_ms, *cursor, EXPORT_CHUNK_ROWS)
            .map_err(io::Error::other)?;
        if page.items.is_empty() {
            break;
        }
        let rows = filter_dedup(page.items, dedup.as_deref_mut());
        for row in rows {
            writer.write_record([
                row.id.to_string(),
                row.ts_ms.to_string(),
                row.service,
                row.env,
                row.lane,
                row.level,
                row.method.unwrap_or_default(),
                row.path.unwrap_or_default(),
                row.status_code.map(|v| v.to_string()).unwrap_or_default(),
                row.latency_ms
                    .map(|v| format!("{v:.2}"))
                    .unwrap_or_default(),
                row.trace_id.unwrap_or_default(),
                row.fingerprint,
                row.message,
            ])?;
        }
        writer.flush()?;
        *cursor = page.next_cursor.as_deref().and_then(decode_cursor);
        if cursor.is_none() {
            break;
        }
    }
    writer.flush()?;
    Ok(())
}

fn filter_dedup(rows: Vec<LogRow>, dedup: Option<&mut BoundedDedup>) -> Vec<LogRow> {
    match dedup {
        None => rows,
        Some(filter) => rows.into_iter().filter(|row| filter.allow(row)).collect(),
    }
}

fn format_ndjson_chunk(rows: &[LogRow]) -> Vec<String> {
    rows.par_iter()
        .filter_map(|row| serde_json::to_string(row).ok())
        .collect()
}

fn row_hash_u64(row: &LogRow) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(row.service.as_bytes());
    hasher.update(b"|");
    hasher.update(row.lane.as_bytes());
    hasher.update(b"|");
    hasher.update(row.fingerprint.as_bytes());
    hasher.update(b"|");
    hasher.update(row.message.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}
