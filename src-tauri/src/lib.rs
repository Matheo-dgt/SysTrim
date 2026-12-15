mod diagnostics;
mod disk_scanner;
mod health;
mod models;
mod platform;
mod rules_loader;
mod security;
mod snapshot;
mod telemetry_history;

use diagnostics::{
    analyze_with_ai, collect_system_diagnostics, AiConfig, AiDiagnosisReport, DiagnosticDigest,
};
use disk_scanner::{clean_target_path, scan_disk_caches, CleanResult, DiskScanReport};
use health::{analyze_health_with_ai, collect_health_report, HealthAiReport, HealthReport};
use security::{run_audit, upgrade_single_package, SecurityAuditReport};
use telemetry_history::{query_history, start_background_sampler, TelemetryHistoryResponse};

use models::{ApplyReport, DiffItem, RuleStatus, Snapshot, SnapshotEntry, SystemInfo};
use platform::{current_backend, current_os_family};
use rules_loader::load_rules_for_os;
use snapshot::SnapshotStore;
use sysinfo::System;

#[tauri::command]
fn get_system_info() -> SystemInfo {
    let mut sys = System::new_all();
    sys.refresh_all();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    let backend = current_backend();

    SystemInfo {
        os_family: current_os_family().to_string(),
        os_name: System::name().unwrap_or_else(|| current_os_family().to_string()),
        os_version: System::os_version().unwrap_or_else(|| "Unknown".to_string()),
        hostname: System::host_name().unwrap_or_else(|| "localhost".to_string()),
        cpu_brand,
        cpu_cores: sys.cpus().len(),
        total_memory_mb: sys.total_memory() / (1024 * 1024),
        used_memory_mb: sys.used_memory() / (1024 * 1024),
        process_count: sys.processes().len(),
        is_elevated: backend.is_elevated(),
    }
}

#[tauri::command]
fn list_rules() -> Result<Vec<RuleStatus>, String> {
    let os = current_os_family();
    let rules = load_rules_for_os(os).map_err(|e| e.to_string())?;
    let backend = current_backend();

    let statuses = rules
        .into_iter()
        .map(|rule| {
            let current_state = backend
                .read_state(&rule.action)
                .unwrap_or_else(|_| "unknown".to_string());
            let already_applied =
                current_state.eq_ignore_ascii_case(&rule.action.desired_summary());
            RuleStatus {
                rule,
                current_state,
                already_applied,
            }
        })
        .collect();

    Ok(statuses)
}

#[tauri::command]
fn preview_diff(rule_ids: Vec<String>) -> Result<Vec<DiffItem>, String> {
    let os = current_os_family();
    let rules = load_rules_for_os(os).map_err(|e| e.to_string())?;
    let backend = current_backend();

    let diffs = rules
        .into_iter()
        .filter(|r| rule_ids.contains(&r.id))
        .map(|rule| {
            let before = backend
                .read_state(&rule.action)
                .unwrap_or_else(|_| "unknown".to_string());
            let after = rule.action.desired_summary();
            let will_change = !before.eq_ignore_ascii_case(&after);
            DiffItem {
                rule_id: rule.id,
                rule_name: rule.name,
                target: rule.action.target_label(),
                risk: rule.risk,
                requires_admin: rule.requires_admin,
                before,
                after,
                will_change,
                breaks_what: rule.breaks_what,
            }
        })
        .collect();

    Ok(diffs)
}

#[tauri::command]
fn apply_rules(rule_ids: Vec<String>, label: Option<String>) -> Result<ApplyReport, String> {
    let os = current_os_family();
    let rules = load_rules_for_os(os).map_err(|e| e.to_string())?;
    let backend = current_backend();
    let store = SnapshotStore::default_store().map_err(|e| e.to_string())?;

    let mut applied_entries = Vec::new();
    let mut skipped_count = 0usize;
    let mut errors = Vec::new();

    for rule in rules.into_iter().filter(|r| rule_ids.contains(&r.id)) {
        let previous_state = backend
            .read_state(&rule.action)
            .unwrap_or_else(|_| "unknown".to_string());
        let desired = rule.action.desired_summary();

        if previous_state.eq_ignore_ascii_case(&desired) {
            skipped_count += 1;
            continue;
        }

        match backend.apply_action(&rule.action) {
            Ok(()) => applied_entries.push(SnapshotEntry {
                rule_id: rule.id,
                rule_name: rule.name,
                action: rule.action,
                previous_state,
                applied_state: desired,
            }),
            Err(err) => errors.push(format!("{} : {}", rule.name, err)),
        }
    }

    let applied_count = applied_entries.len();
    let snapshot_id = if !applied_entries.is_empty() {
        let snap_label = label.unwrap_or_else(|| format!("Optimisation ({applied_count} règles)"));
        let saved = store
            .save(os, snap_label, applied_entries)
            .map_err(|e| e.to_string())?;
        Some(saved.id)
    } else {
        None
    };

    Ok(ApplyReport {
        snapshot_id,
        applied_count,
        skipped_count,
        errors,
    })
}

#[tauri::command]
fn list_snapshots() -> Result<Vec<Snapshot>, String> {
    let store = SnapshotStore::default_store().map_err(|e| e.to_string())?;
    store.list().map_err(|e| e.to_string())
}

#[tauri::command]
fn rollback_snapshot(snapshot_id: String) -> Result<ApplyReport, String> {
    let store = SnapshotStore::default_store().map_err(|e| e.to_string())?;
    let snap = store.get(&snapshot_id).map_err(|e| e.to_string())?;
    let backend = current_backend();

    let mut applied_count = 0usize;
    let mut errors = Vec::new();

    for entry in snap.entries.iter().rev() {
        match backend.revert_entry(entry) {
            Ok(()) => applied_count += 1,
            Err(err) => errors.push(format!("{} : {}", entry.rule_name, err)),
        }
    }

    Ok(ApplyReport {
        snapshot_id: Some(snapshot_id),
        applied_count,
        skipped_count: 0,
        errors,
    })
}

#[tauri::command]
fn scan_diagnostics(days: u32) -> Result<DiagnosticDigest, String> {
    collect_system_diagnostics(days)
}

#[tauri::command]
async fn analyze_diagnostics_ai(
    digest: DiagnosticDigest,
    config: AiConfig,
) -> Result<AiDiagnosisReport, String> {
    analyze_with_ai(digest, config).await
}

#[tauri::command]
async fn run_security_audit() -> Result<SecurityAuditReport, String> {
    tauri::async_runtime::spawn_blocking(run_audit)
        .await
        .map_err(|e| format!("Tâche d'audit interrompue : {e}"))?
}

#[tauri::command]
async fn upgrade_package(package_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || upgrade_single_package(&package_id))
        .await
        .map_err(|e| format!("Tâche de mise à jour interrompue : {e}"))?
}

#[tauri::command]
async fn scan_disk(include_dev_projects: bool) -> Result<DiskScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || scan_disk_caches(include_dev_projects))
        .await
        .map_err(|e| format!("Scan disque interrompu : {e}"))
}

#[tauri::command]
async fn clean_disk_target(path: String) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || clean_target_path(&path))
        .await
        .map_err(|e| format!("Nettoyage interrompu : {e}"))?
}

#[tauri::command]
async fn get_health_report() -> Result<HealthReport, String> {
    tauri::async_runtime::spawn_blocking(collect_health_report)
        .await
        .map_err(|e| format!("Lecture capteurs interrompue : {e}"))
}

#[tauri::command]
async fn analyze_health_ai(
    report: HealthReport,
    config: AiConfig,
) -> Result<HealthAiReport, String> {
    analyze_health_with_ai(report, config).await
}

#[tauri::command]
fn get_telemetry_history(minutes: u32) -> TelemetryHistoryResponse {
    query_history(minutes)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|_app| {
            start_background_sampler();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_system_info,
            list_rules,
            preview_diff,
            apply_rules,
            list_snapshots,
            rollback_snapshot,
            scan_diagnostics,
            analyze_diagnostics_ai,
            run_security_audit,
            upgrade_package,
            scan_disk,
            clean_disk_target,
            get_health_report,
            analyze_health_ai,
            get_telemetry_history,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SysTrim Tauri application");
}
