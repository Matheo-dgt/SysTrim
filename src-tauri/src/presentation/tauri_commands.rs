use crate::application::{correlation_use_cases, optimization_use_cases};
use crate::domain::correlation::UnifiedCorrelationBundle;
use crate::domain::diagnostics::{AiConfig, AiDiagnosisReport, DiagnosticDigest};
use crate::domain::disk::{CleanResult, DiskScanReport};
use crate::domain::health::{HealthAiReport, HealthReport, TelemetryHistoryResponse};
use crate::domain::optimization::{ApplyReport, DiffItem, RuleStatus, Snapshot, SystemInfo};
use crate::domain::performance::{
    BootAction, BootActionResult, BootProfileReport, ProcessKillResult, VampireReport,
};
use crate::domain::security::{
    DriverUpdateResult, OutdatedPackage, PackageDetails, PackageVulnerabilityReport,
    PortFirewallResult, SecurityAuditReport,
};
use crate::infrastructure::ai::{cve_advisor, http_ai_advisor};
use crate::infrastructure::persistence::json_snapshot_repository::JsonSnapshotRepository;
use crate::infrastructure::persistence::memory_telemetry_buffer::query_history;
use crate::infrastructure::persistence::toml_rule_catalog::TomlRuleCatalog;
use crate::infrastructure::system::disk_walker::{clean_target_path, scan_disk_caches};
use crate::infrastructure::system::hardware_probe::collect_health_report;
use crate::infrastructure::system::log_collector::collect_system_diagnostics;
use crate::infrastructure::system::performance_profiler::{
    collect_boot_profile, manage_boot_entry as manage_boot_entry_impl,
    scan_vampire_processes as scan_vampire_processes_impl,
    terminate_vampire_process as terminate_vampire_process_impl,
};
use crate::infrastructure::system::security_scanner::{
    block_listening_port as block_listening_port_impl, inspect_package_details,
    install_driver_update_for_device, run_audit, trigger_driver_update,
    unblock_listening_port as unblock_listening_port_impl, uninstall_single_package,
    upgrade_single_package,
};
use crate::infrastructure::system::{current_backend, current_os_family};

#[tauri::command]
pub fn get_system_info() -> SystemInfo {
    let backend = current_backend();
    optimization_use_cases::get_system_overview(current_os_family(), backend.as_ref())
}

#[tauri::command]
pub fn list_rules() -> Result<Vec<RuleStatus>, String> {
    let backend = current_backend();
    optimization_use_cases::list_rule_statuses(
        current_os_family(),
        &TomlRuleCatalog,
        backend.as_ref(),
    )
}

#[tauri::command]
pub fn preview_diff(rule_ids: Vec<String>) -> Result<Vec<DiffItem>, String> {
    let backend = current_backend();
    optimization_use_cases::preview_rule_diff(
        current_os_family(),
        &rule_ids,
        &TomlRuleCatalog,
        backend.as_ref(),
    )
}

#[tauri::command]
pub fn apply_rules(rule_ids: Vec<String>, label: Option<String>) -> Result<ApplyReport, String> {
    let backend = current_backend();
    let repo = JsonSnapshotRepository::default_repo()?;
    optimization_use_cases::apply_selected_rules(
        current_os_family(),
        &rule_ids,
        label,
        &TomlRuleCatalog,
        backend.as_ref(),
        &repo,
    )
}

#[tauri::command]
pub fn list_snapshots() -> Result<Vec<Snapshot>, String> {
    let repo = JsonSnapshotRepository::default_repo()?;
    optimization_use_cases::list_all_snapshots(&repo)
}

#[tauri::command]
pub fn rollback_snapshot(snapshot_id: String) -> Result<ApplyReport, String> {
    let backend = current_backend();
    let repo = JsonSnapshotRepository::default_repo()?;
    optimization_use_cases::rollback_to_snapshot(snapshot_id, backend.as_ref(), &repo)
}

#[tauri::command]
pub fn scan_diagnostics(days: u32) -> Result<DiagnosticDigest, String> {
    collect_system_diagnostics(days)
}

#[tauri::command]
pub async fn analyze_diagnostics_ai(
    digest: DiagnosticDigest,
    config: AiConfig,
) -> Result<AiDiagnosisReport, String> {
    http_ai_advisor::analyze_diagnostics(digest, config).await
}

#[tauri::command]
pub async fn run_security_audit() -> Result<SecurityAuditReport, String> {
    tauri::async_runtime::spawn_blocking(run_audit)
        .await
        .map_err(|e| format!("Tâche d'audit interrompue : {e}"))?
}

#[tauri::command]
pub async fn upgrade_package(package_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || upgrade_single_package(&package_id))
        .await
        .map_err(|e| format!("Tâche de mise à jour interrompue : {e}"))?
}

#[tauri::command]
pub async fn uninstall_package(package_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_single_package(&package_id))
        .await
        .map_err(|e| format!("Tâche de désinstallation interrompue : {e}"))?
}

#[tauri::command]
pub async fn get_package_details(
    name: String,
    package_id: String,
) -> Result<PackageDetails, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_package_details(&name, &package_id))
        .await
        .map_err(|e| format!("Inspection du logiciel interrompue : {e}"))
}

#[tauri::command]
pub async fn update_driver(device_name: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || trigger_driver_update(&device_name))
        .await
        .map_err(|e| format!("Ouverture mise à jour pilote interrompue : {e}"))?
}

#[tauri::command]
pub async fn install_driver_update(device_name: String) -> Result<DriverUpdateResult, String> {
    tauri::async_runtime::spawn_blocking(move || install_driver_update_for_device(&device_name))
        .await
        .map_err(|e| format!("Mise à jour pilote interrompue : {e}"))
}

#[tauri::command]
pub async fn block_listening_port(
    protocol: String,
    port: u16,
) -> Result<PortFirewallResult, String> {
    tauri::async_runtime::spawn_blocking(move || block_listening_port_impl(&protocol, port))
        .await
        .map_err(|e| format!("Blocage pare-feu interrompu : {e}"))?
}

#[tauri::command]
pub async fn unblock_listening_port(
    protocol: String,
    port: u16,
) -> Result<PortFirewallResult, String> {
    tauri::async_runtime::spawn_blocking(move || unblock_listening_port_impl(&protocol, port))
        .await
        .map_err(|e| format!("Déblocage pare-feu interrompu : {e}"))?
}

#[tauri::command]
pub async fn check_packages_vulnerabilities(
    packages: Vec<OutdatedPackage>,
    ai_config: Option<AiConfig>,
) -> Result<Vec<PackageVulnerabilityReport>, String> {
    cve_advisor::check_outdated_packages_vulnerabilities(packages, ai_config).await
}

#[tauri::command]
pub async fn scan_disk(include_dev_projects: bool) -> Result<DiskScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || scan_disk_caches(include_dev_projects))
        .await
        .map_err(|e| format!("Scan disque interrompu : {e}"))
}

#[tauri::command]
pub async fn clean_disk_target(path: String) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || clean_target_path(&path))
        .await
        .map_err(|e| format!("Nettoyage interrompu : {e}"))?
}

#[tauri::command]
pub async fn get_health_report() -> Result<HealthReport, String> {
    tauri::async_runtime::spawn_blocking(collect_health_report)
        .await
        .map_err(|e| format!("Lecture capteurs interrompue : {e}"))
}

#[tauri::command]
pub async fn analyze_health_ai(
    report: HealthReport,
    config: AiConfig,
) -> Result<HealthAiReport, String> {
    http_ai_advisor::analyze_health(report, config).await
}

#[tauri::command]
pub fn get_telemetry_history(minutes: u32) -> TelemetryHistoryResponse {
    query_history(minutes)
}

#[tauri::command]
pub async fn run_unified_correlation() -> Result<UnifiedCorrelationBundle, String> {
    correlation_use_cases::run_unified_correlation().await
}

#[tauri::command]
pub async fn get_boot_profile() -> Result<BootProfileReport, String> {
    tauri::async_runtime::spawn_blocking(collect_boot_profile)
        .await
        .map_err(|e| format!("Analyse du démarrage interrompue : {e}"))
}

#[tauri::command]
pub async fn manage_boot_entry(
    entry_id: String,
    name: String,
    command: String,
    location: String,
    action: BootAction,
) -> Result<BootActionResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        manage_boot_entry_impl(&entry_id, &name, &command, &location, action)
    })
    .await
    .map_err(|e| format!("Modification démarrage interrompue : {e}"))?
}

#[tauri::command]
pub async fn scan_vampire_processes() -> Result<VampireReport, String> {
    tauri::async_runtime::spawn_blocking(scan_vampire_processes_impl)
        .await
        .map_err(|e| format!("Analyse des processus interrompue : {e}"))
}

#[tauri::command]
pub async fn terminate_vampire_process(
    pid: u32,
    name: String,
) -> Result<ProcessKillResult, String> {
    tauri::async_runtime::spawn_blocking(move || terminate_vampire_process_impl(pid, &name))
        .await
        .map_err(|e| format!("Arrêt processus interrompu : {e}"))?
}
