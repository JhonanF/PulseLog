use std::path::PathBuf;

use clap::{Parser, Subcommand};

use pulselog::cli::{deploy_cmd, diff_cmd, scan, watch};
use pulselog::config::PulseConfig;

#[derive(Parser)]
#[command(
    name = "pulselog",
    version,
    about = "Lightweight X-Ray log triage, secret leak radar, and SQLite FTS5 engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a historical log file through the X-Ray parser and triage it into a clean .db
    Scan {
        /// Path to the log file to scan
        file: PathBuf,
        /// Optional explicit SQLite .db output path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Default service name when not present in the log line
        #[arg(long, default_value = "app")]
        service: String,
        /// Default environment name
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Watch live logs from a file or stdin pipe with Bat-Signal alerting
    Watch {
        /// Optional file path to tail (defaults to reading stdin)
        file: Option<PathBuf>,
        /// Optional explicit SQLite .db output path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Default service name
        #[arg(long, default_value = "app")]
        service: String,
        /// Default environment name
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Forensic comparison between two daily PulseLog .db files
    Diff {
        /// Older baseline .db file
        old_db: PathBuf,
        /// Newer .db file to compare against baseline
        new_db: PathBuf,
    },
    /// Record a deployment marker so new bugs are tagged with the offending version
    MarkDeploy {
        /// Service identifier (e.g. checkout-api)
        #[arg(long)]
        service: String,
        /// Release or commit version (e.g. v1.4.2)
        #[arg(long)]
        version: String,
        /// Optional explicit SQLite .db output path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional deploy notes
        #[arg(long)]
        notes: Option<String>,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let config = PulseConfig::from_env();

    match cli.command {
        Commands::Scan {
            file,
            db,
            service,
            env,
        } => {
            let report = scan::run_scan_file(&file, db, &service, &env, &config)?;
            scan::print_scan_summary(&report, &config)?;
        }
        Commands::Watch {
            file,
            db,
            service,
            env,
        } => {
            watch::run_watch(file, db, service, env, config).await?;
        }
        Commands::Diff { old_db, new_db } => {
            diff_cmd::run_diff(&old_db, &new_db)?;
        }
        Commands::MarkDeploy {
            service,
            version,
            db,
            notes,
        } => {
            deploy_cmd::run_mark_deploy(service, version, db, notes, &config)?;
        }
    }

    Ok(())
}
