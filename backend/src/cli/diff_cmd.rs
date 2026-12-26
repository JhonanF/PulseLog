use std::path::Path;

use crate::db::diff_databases;

pub fn run_diff(old_db: &Path, new_db: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let report = diff_databases(old_db, new_db)?;

    println!("=== PulseLog Forensic Diff ===");
    println!("Old DB: {}", old_db.display());
    println!("New DB: {}", new_db.display());

    println!("\n[BUGS]");
    println!("  New      : {}", report.new_bugs.len());
    for bug in &report.new_bugs {
        let deploy = bug
            .deploy_version
            .as_deref()
            .map(|v| format!(" [NEW IN {v}]"))
            .unwrap_or_default();
        println!(
            "    + {}{deploy} ({}) x{}: {}",
            bug.service, bug.fingerprint, bug.new_occurrences, bug.sample_message
        );
    }

    println!("  Resolved : {}", report.resolved_bugs.len());
    for bug in &report.resolved_bugs {
        println!(
            "    - {} ({}) was x{}: {}",
            bug.service, bug.fingerprint, bug.old_occurrences, bug.sample_message
        );
    }

    println!("  Worsened : {}", report.worsened_bugs.len());
    for bug in &report.worsened_bugs {
        println!(
            "    ! {} ({}) {} -> {}: {}",
            bug.service,
            bug.fingerprint,
            bug.old_occurrences,
            bug.new_occurrences,
            bug.sample_message
        );
    }

    println!(
        "\n[SECURITY]\n  {} -> {} (delta: {:+})",
        report.security_old, report.security_new, report.security_delta
    );
    println!(
        "[SECRET LEAKS]\n  {} -> {} (delta: {:+})",
        report.leaks_old, report.leaks_new, report.leaks_delta
    );

    if !report.latency_regressions.is_empty() {
        println!("\n[LATENCY REGRESSIONS (>25% slower)]");
        for reg in &report.latency_regressions {
            println!(
                "  - {} : {:.1}ms -> {:.1}ms (+{:.1}%)",
                reg.service, reg.old_avg_ms, reg.new_avg_ms, reg.delta_pct
            );
        }
    }

    Ok(())
}
