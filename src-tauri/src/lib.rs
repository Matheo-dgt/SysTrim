mod application;
mod domain;
mod infrastructure;
mod presentation;

use infrastructure::persistence::memory_telemetry_buffer::start_background_sampler;
use presentation::tauri_commands::{
    analyze_diagnostics_ai, analyze_health_ai, apply_rules, block_listening_port,
    check_packages_vulnerabilities, clean_disk_target, get_boot_profile, get_health_report,
    get_package_details, get_system_info, get_telemetry_history, install_driver_update, list_rules,
    list_snapshots, manage_boot_entry, preview_diff, rollback_snapshot, run_security_audit,
    run_unified_correlation, scan_diagnostics, scan_disk, scan_vampire_processes,
    terminate_vampire_process, unblock_listening_port, uninstall_package, update_driver,
    upgrade_package,
};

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
            uninstall_package,
            get_package_details,
            update_driver,
            install_driver_update,
            block_listening_port,
            unblock_listening_port,
            check_packages_vulnerabilities,
            scan_disk,
            clean_disk_target,
            get_health_report,
            analyze_health_ai,
            get_telemetry_history,
            run_unified_correlation,
            get_boot_profile,
            manage_boot_entry,
            scan_vampire_processes,
            terminate_vampire_process,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SysTrim Tauri application");
}
