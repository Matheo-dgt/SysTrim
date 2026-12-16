use crate::domain::optimization::{
    ApplyReport, DiffItem, RuleStatus, Snapshot, SnapshotEntry, SystemInfo,
};
use crate::domain::ports::{RuleCatalogPort, SnapshotRepositoryPort, SystemBackendPort};
use sysinfo::System;

pub fn get_system_overview(os_family: &str, backend: &dyn SystemBackendPort) -> SystemInfo {
    let mut sys = System::new_all();
    sys.refresh_all();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    SystemInfo {
        os_family: os_family.to_string(),
        os_name: System::name().unwrap_or_else(|| os_family.to_string()),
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

pub fn list_rule_statuses(
    os_family: &str,
    catalog: &dyn RuleCatalogPort,
    backend: &dyn SystemBackendPort,
) -> Result<Vec<RuleStatus>, String> {
    let rules = catalog.load_for_os(os_family)?;

    Ok(rules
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
        .collect())
}

pub fn preview_rule_diff(
    os_family: &str,
    rule_ids: &[String],
    catalog: &dyn RuleCatalogPort,
    backend: &dyn SystemBackendPort,
) -> Result<Vec<DiffItem>, String> {
    let rules = catalog.load_for_os(os_family)?;

    Ok(rules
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
        .collect())
}

pub fn apply_selected_rules(
    os_family: &str,
    rule_ids: &[String],
    label: Option<String>,
    catalog: &dyn RuleCatalogPort,
    backend: &dyn SystemBackendPort,
    snapshots: &dyn SnapshotRepositoryPort,
) -> Result<ApplyReport, String> {
    let rules = catalog.load_for_os(os_family)?;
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
        Some(snapshots.save(os_family, snap_label, applied_entries)?.id)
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

pub fn list_all_snapshots(snapshots: &dyn SnapshotRepositoryPort) -> Result<Vec<Snapshot>, String> {
    snapshots.list()
}

pub fn rollback_to_snapshot(
    snapshot_id: String,
    backend: &dyn SystemBackendPort,
    snapshots: &dyn SnapshotRepositoryPort,
) -> Result<ApplyReport, String> {
    let snap = snapshots.get(&snapshot_id)?;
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
