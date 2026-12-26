use std::path::PathBuf;

use chrono::Utc;

use crate::config::PulseConfig;
use crate::db::{daily_db_path, open_writer_conn, record_deploy};
use crate::model::DeployMarker;

pub fn run_mark_deploy(
    service: String,
    version: String,
    explicit_db: Option<PathBuf>,
    notes: Option<String>,
    config: &PulseConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let ts_ms = Utc::now().timestamp_millis();
    let db_path = explicit_db.unwrap_or_else(|| daily_db_path(&config.data_dir, ts_ms));
    let conn = open_writer_conn(&db_path, config)?;

    let marker = DeployMarker {
        service: service.clone(),
        version: version.clone(),
        ts_ms,
        notes,
    };
    record_deploy(&conn, &marker)?;

    println!(
        "Recorded deploy marker: service='{service}' version='{version}' ts_ms={ts_ms} db='{}'",
        db_path.display()
    );
    Ok(())
}
