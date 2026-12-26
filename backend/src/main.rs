use std::path::PathBuf;

use clap::{Parser, Subcommand};

use pulselog::cli::{deploy_cmd, diff_cmd, scan, serve, watch};
use pulselog::config::PulseConfig;

#[derive(Parser)]
#[command(
    name = "pulselog",
    version,
    about = "Lightweight single-binary log triage and SQLite FTS5 observability engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a log file into a structured SQLite database
    Scan {
        /// Path to the input log file
        file: PathBuf,
        /// Output SQLite .db path (defaults to daily file in data dir)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Fallback service name
        #[arg(long, default_value = "app")]
        service: String,
        /// Fallback environment name
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Tail a file or stdin stream with live high-severity alerts
    Watch {
        /// File path to tail (reads stdin when omitted)
        file: Option<PathBuf>,
        /// Output SQLite .db path (defaults to daily file in data dir)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Fallback service name
        #[arg(long, default_value = "app")]
        service: String,
        /// Fallback environment name
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Compare two daily PulseLog .db files
    Diff {
        /// Baseline .db file
        old_db: PathBuf,
        /// Target .db file
        new_db: PathBuf,
    },
    /// Record a deployment marker for regression attribution
    MarkDeploy {
        /// Service name
        #[arg(long)]
        service: String,
        /// Release version or commit SHA
        #[arg(long)]
        version: String,
        /// Target SQLite .db path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional release notes
        #[arg(long)]
        notes: Option<String>,
    },
    /// Run the HTTP ingestion, search, and streaming export server
    Serve {
        /// Bind address (defaults to 127.0.0.1:8080)
        #[arg(long)]
        bind: Option<String>,
        /// Output SQLite .db path (defaults to daily file in data dir)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Seed realistic sample events across all triage lanes when DB is empty
        #[arg(long)]
        demo: bool,
        /// Disable embedded web UI (API only)
        #[arg(long)]
        no_ui: bool,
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
        Commands::Serve {
            bind,
            db,
            demo,
            no_ui,
        } => {
            serve::run_serve(bind, db, demo, no_ui, config).await?;
        }
    }

    Ok(())
}
