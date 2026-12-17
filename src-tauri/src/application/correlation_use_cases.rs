use crate::domain::correlation::{correlate_modules, UnifiedCorrelationBundle};
use crate::infrastructure::system::{
    disk_walker::scan_disk_caches, hardware_probe::collect_health_report,
    log_collector::collect_system_diagnostics, security_scanner::run_audit,
};

/// Exécute les 4 scanners en parallèle, croise leurs signaux, et renvoie le bundle complet
/// pour alimenter tous les onglets sans re-scan.
pub async fn run_unified_correlation() -> Result<UnifiedCorrelationBundle, String> {
    let health_task = tauri::async_runtime::spawn_blocking(collect_health_report);
    let security_task = tauri::async_runtime::spawn_blocking(run_audit);
    let diag_task = tauri::async_runtime::spawn_blocking(|| collect_system_diagnostics(30));
    let disk_task = tauri::async_runtime::spawn_blocking(|| scan_disk_caches(false));

    let health = health_task
        .await
        .map_err(|e| format!("Collecte santé interrompue : {e}"))?;
    let security = security_task
        .await
        .map_err(|e| format!("Audit sécurité interrompu : {e}"))??;
    let diagnostics = diag_task
        .await
        .map_err(|e| format!("Collecte logs interrompue : {e}"))??;
    let disk = disk_task
        .await
        .map_err(|e| format!("Scan disque interrompu : {e}"))?;

    let report = correlate_modules(&health, &security, &diagnostics, &disk);
    Ok(UnifiedCorrelationBundle {
        report,
        health,
        security,
        diagnostics,
        disk,
    })
}
