#[cfg(not(target_os = "windows"))]
use crate::domain::optimization::is_protected_os_service;
use crate::domain::performance::{
    classify_vampire_impact, is_protected_boot_entry, is_protected_system_process,
    is_safe_boot_entry_name, BootAction, BootActionResult, BootEntry, BootImpact,
    BootProfileReport, ProcessKillResult, VampireProcess, VampireReport,
};
use crate::infrastructure::system::current_os_family;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BootRollbackRecord {
    id: String,
    name: String,
    command: String,
    location: String,
    source_kind: String,
    action: BootAction,
}

fn rollback_store_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(std::env::temp_dir);
    base.join("SysTrim").join("boot_rollback.json")
}

fn load_rollback_map() -> HashMap<String, BootRollbackRecord> {
    let path = rollback_store_path();
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_rollback_map(map: &HashMap<String, BootRollbackRecord>) -> Result<(), String> {
    let path = rollback_store_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Impossible de créer le dossier de sauvegarde : {e}"))?;
    }
    let json = serde_json::to_string_pretty(map)
        .map_err(|e| format!("Sérialisation rollback impossible : {e}"))?;
    std::fs::write(path, json).map_err(|e| format!("Écriture du fichier rollback impossible : {e}"))
}

#[cfg(target_os = "windows")]
fn run_powershell_utf8(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Impossible d'exécuter PowerShell : {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("PowerShell a échoué (code {:?})", output.status.code())
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "windows")]
fn estimate_windows_entry_impact(name: &str, command: &str) -> (BootImpact, u64) {
    let combined = format!("{name} {command}").to_lowercase();
    if combined.contains("steam")
        || combined.contains("discord")
        || combined.contains("teams")
        || combined.contains("onedrive")
        || combined.contains("epic")
        || combined.contains("adobe")
        || combined.contains("spotify")
        || combined.contains("docker")
    {
        (BootImpact::High, 2800)
    } else if combined.contains("update")
        || combined.contains("helper")
        || combined.contains("tray")
        || combined.contains("logi")
        || combined.contains("razer")
        || combined.contains("icue")
        || combined.contains("edge")
    {
        (BootImpact::Medium, 1200)
    } else {
        (BootImpact::Low, 450)
    }
}

#[cfg(target_os = "windows")]
fn sanitize_task_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    format!("SysTrim_Defer_{clean}")
}

#[cfg(target_os = "windows")]
pub fn collect_boot_profile() -> BootProfileReport {
    let rollbacks = load_rollback_map();

    // 1. Temps de démarrage via Event ID 100 (Microsoft-Windows-Diagnostics-Performance/Operational)
    let boot_time_script = r#"
$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} -MaxEvents 1 -ErrorAction SilentlyContinue
if ($ev) {
  $xml = [xml]$ev.ToXml()
  $data = @{}
  foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
  [PSCustomObject]@{
    BootTimeMs = [int64]($data['BootTime'])
    MainPathMs = [int64]($data['MainPathBootTime'])
    PostBootMs = [int64]($data['BootPostBootTime'])
  } | ConvertTo-Json -Compress
}
"#;

    let (mut total_boot_seconds, mut firmware_seconds, mut os_seconds) = (None, None, None);
    let mut measurement_source =
        "Journal Windows Diagnostics-Performance (Event ID 100)".to_string();

    if let Ok(json) = run_powershell_utf8(boot_time_script) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json) {
            if let Some(ms) = val["BootTimeMs"].as_i64() {
                if ms > 0 {
                    total_boot_seconds = Some((ms as f32 / 1000.0 * 10.0).round() / 10.0);
                }
            }
            if let Some(ms) = val["MainPathMs"].as_i64() {
                if ms > 0 {
                    os_seconds = Some((ms as f32 / 1000.0 * 10.0).round() / 10.0);
                }
            }
            if let (Some(tot), Some(os_s)) = (total_boot_seconds, os_seconds) {
                let post = (tot - os_s).max(0.0);
                firmware_seconds = Some((post * 10.0).round() / 10.0);
            }
        }
    }

    if total_boot_seconds.is_none() {
        measurement_source =
            "Registre démarrage Windows (Event ID 100 indisponible sans droits ou boot rapide)"
                .into();
    }

    // 2. Entrées de démarrage HKCU & HKLM Run
    let startup_script = r#"
$items = @()
$paths = @(
  @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc = 'HKCU\Run' },
  @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc = 'HKLM\Run' }
)
foreach ($p in $paths) {
  if (Test-Path $p.Path) {
    $props = Get-ItemProperty -Path $p.Path -ErrorAction SilentlyContinue
    if ($props) {
      foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) {
          $items += [PSCustomObject]@{
            Name = $prop.Name
            Command = [string]$prop.Value
            Location = $p.Loc
          }
        }
      }
    }
  }
}
$items | ConvertTo-Json -Compress
"#;

    let mut entries: Vec<BootEntry> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    if let Ok(raw) = run_powershell_utf8(startup_script) {
        if !raw.is_empty() {
            let parsed: Vec<serde_json::Value> = match serde_json::from_str(&raw) {
                Ok(serde_json::Value::Array(arr)) => arr,
                Ok(obj @ serde_json::Value::Object(_)) => vec![obj],
                _ => vec![],
            };
            for item in parsed {
                let name = item["Name"].as_str().unwrap_or("").trim().to_string();
                let command = item["Command"].as_str().unwrap_or("").trim().to_string();
                let location = item["Location"].as_str().unwrap_or("HKCU\\Run").to_string();
                if name.is_empty() || is_protected_boot_entry(&name) {
                    continue;
                }
                let id = format!("{location}::{name}");
                seen_ids.insert(id.clone());
                let (impact, est_ms) = estimate_windows_entry_impact(&name, &command);
                entries.push(BootEntry {
                    id,
                    name,
                    command,
                    location: location.clone(),
                    source_kind: "registry_run".into(),
                    impact,
                    estimated_ms: Some(est_ms),
                    enabled: true,
                    deferred: false,
                    can_rollback: false,
                    description: if location.starts_with("HKCU") {
                        "Lancé automatiquement à l'ouverture de votre session utilisateur."
                            .into()
                    } else {
                        "Lancé pour tous les utilisateurs (droits administrateur requis pour modifier)."
                            .into()
                    },
                });
            }
        }
    }

    // Ajouter les entrées désactivées ou différées par SysTrim (restaurables en 1 clic)
    for (id, rec) in rollbacks {
        if seen_ids.contains(&id) {
            continue;
        }
        let (impact, est_ms) = estimate_windows_entry_impact(&rec.name, &rec.command);
        let deferred = rec.action == BootAction::Defer;
        entries.push(BootEntry {
            id,
            name: rec.name,
            command: rec.command,
            location: rec.location,
            source_kind: rec.source_kind,
            impact,
            estimated_ms: Some(est_ms),
            enabled: false,
            deferred,
            can_rollback: true,
            description: if deferred {
                "Différé de 90 s après l'ouverture de session via tâche planifiée SysTrim (restaurable)."
                    .into()
            } else {
                "Désactivé par SysTrim avec sauvegarde du registre (restaurable en 1 clic)."
                    .into()
            },
        });
    }

    entries.sort_by_key(|e| {
        (
            match e.impact {
                BootImpact::High => 0,
                BootImpact::Medium => 1,
                BootImpact::Low => 2,
            },
            !e.enabled,
            e.name.to_lowercase(),
        )
    });

    BootProfileReport {
        generated_at: Utc::now(),
        os_family: current_os_family().into(),
        total_boot_seconds,
        firmware_seconds,
        os_seconds,
        measurement_source,
        entries,
    }
}

#[cfg(target_os = "linux")]
pub fn collect_boot_profile() -> BootProfileReport {
    let mut total_boot_seconds = None;
    let mut firmware_seconds = None;
    let mut os_seconds = None;
    let mut entries: Vec<BootEntry> = Vec::new();
    let rollbacks = load_rollback_map();

    if let Ok(out) = std::process::Command::new("systemd-analyze")
        .arg("time")
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        // Exemple : "Startup finished in 3.210s (firmware) + 2.100s (kernel) + 8.450s (userspace) = 13.760s"
        if let Some(eq_idx) = stdout.find('=') {
            let tail = stdout[eq_idx + 1..].trim();
            if let Some(sec_str) = tail.split('s').next() {
                if let Ok(sec) = sec_str.trim().parse::<f32>() {
                    total_boot_seconds = Some((sec * 10.0).round() / 10.0);
                }
            }
        }
        for part in stdout.split('+') {
            if part.contains("(firmware)") {
                if let Some(num) = part
                    .split('s')
                    .next()
                    .and_then(|s| s.split_whitespace().last())
                {
                    firmware_seconds = num.parse::<f32>().ok();
                }
            } else if part.contains("(userspace)") {
                if let Some(num) = part
                    .split('s')
                    .next()
                    .and_then(|s| s.split_whitespace().last())
                {
                    os_seconds = num.parse::<f32>().ok();
                }
            }
        }
    }

    if let Ok(out) = std::process::Command::new("systemd-analyze")
        .arg("blame")
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().take(20) {
            let trimmed = line.trim();
            let mut parts = trimmed.split_whitespace();
            let Some(dur_str) = parts.next() else {
                continue;
            };
            let Some(unit) = parts.next() else {
                continue;
            };
            if is_protected_boot_entry(unit) || is_protected_os_service(unit) {
                continue;
            }
            let ms = if let Some(v) = dur_str.strip_suffix("ms") {
                v.parse::<f64>().unwrap_or(0.0) as u64
            } else if let Some(v) = dur_str.strip_suffix('s') {
                (v.parse::<f64>().unwrap_or(0.0) * 1000.0) as u64
            } else {
                0
            };
            let impact = if ms >= 2000 {
                BootImpact::High
            } else if ms >= 700 {
                BootImpact::Medium
            } else {
                BootImpact::Low
            };
            let id = format!("systemd::{unit}");
            let rec = rollbacks.get(&id);
            entries.push(BootEntry {
                id,
                name: unit.to_string(),
                command: format!("systemctl status {unit}"),
                location: "systemd".into(),
                source_kind: "systemd_service".into(),
                impact,
                estimated_ms: Some(ms),
                enabled: rec.is_none(),
                deferred: rec.map(|r| r.action == BootAction::Defer).unwrap_or(false),
                can_rollback: rec.is_some(),
                description: format!(
                    "Service systemd mesuré à {dur_str} lors du dernier démarrage."
                ),
            });
        }
    }

    BootProfileReport {
        generated_at: Utc::now(),
        os_family: current_os_family().into(),
        total_boot_seconds,
        firmware_seconds,
        os_seconds,
        measurement_source: "systemd-analyze time & blame".into(),
        entries,
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn collect_boot_profile() -> BootProfileReport {
    BootProfileReport {
        generated_at: Utc::now(),
        os_family: current_os_family().into(),
        total_boot_seconds: None,
        firmware_seconds: None,
        os_seconds: None,
        measurement_source: "Non supporté sur cet OS".into(),
        entries: vec![],
    }
}

#[cfg(target_os = "windows")]
pub fn manage_boot_entry(
    entry_id: &str,
    name: &str,
    _command: &str,
    location: &str,
    action: BootAction,
) -> Result<BootActionResult, String> {
    if !is_safe_boot_entry_name(name) {
        return Err("Sécurité : nom d'entrée de démarrage invalide.".into());
    }
    if action != BootAction::Restore && is_protected_boot_entry(name) {
        return Err(format!(
            "Sécurité : l'entrée essentielle « {name} » est protégée et ne peut pas être modifiée."
        ));
    }

    let mut rollbacks = load_rollback_map();
    let reg_path = if location.starts_with("HKLM") {
        r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
    } else {
        r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    };
    let escaped_name = name.replace('\'', "''");
    let task_name = sanitize_task_name(name);

    match action {
        BootAction::Disable => {
            // Lire la vraie valeur depuis le registre Windows (ne jamais faire confiance à la commande IPC)
            let read_script = format!(
                "(Get-ItemPropertyValue -Path '{reg_path}' -Name '{escaped_name}' -ErrorAction Stop)"
            );
            let real_command = run_powershell_utf8(&read_script)
                .map_err(|e| format!("Entrée « {name} » introuvable dans {location} : {e}"))?;

            let script = format!(
                "Remove-ItemProperty -Path '{reg_path}' -Name '{escaped_name}' -ErrorAction Stop"
            );
            run_powershell_utf8(&script).map_err(|e| {
                if location.starts_with("HKLM") {
                    format!("Droits administrateur requis pour modifier HKLM\\Run : {e}")
                } else {
                    format!("Impossible de désactiver « {name} » : {e}")
                }
            })?;

            // Persister le rollback uniquement APRÈS succès OS (aucun rollback fantôme)
            rollbacks.insert(
                entry_id.to_string(),
                BootRollbackRecord {
                    id: entry_id.to_string(),
                    name: name.to_string(),
                    command: real_command,
                    location: location.to_string(),
                    source_kind: "registry_run".into(),
                    action: BootAction::Disable,
                },
            );
            save_rollback_map(&rollbacks)?;

            Ok(BootActionResult {
                entry_id: entry_id.to_string(),
                action,
                success: true,
                message: format!(
                    "« {name} » a été désactivé au démarrage (sauvegarde enregistrée pour restauration en 1 clic)."
                ),
            })
        }
        BootAction::Defer => {
            let read_script = format!(
                "(Get-ItemPropertyValue -Path '{reg_path}' -Name '{escaped_name}' -ErrorAction Stop)"
            );
            let real_command = run_powershell_utf8(&read_script)
                .map_err(|e| format!("Entrée « {name} » introuvable dans {location} : {e}"))?;
            if real_command.len() > 260 {
                return Err(format!(
                    "Impossible de différer « {name} » via tâche planifiée (commande > 260 caractères). Utilisez Désactiver à la place."
                ));
            }

            // Ordre atomique sûr : créer la tâche différée D'ABORD, puis retirer la clé Run
            let escaped_cmd = real_command.replace('\'', "''");
            let create_task_script = format!(
                "schtasks /Create /SC ONLOGON /DELAY 0001:30 /TN '{task_name}' /TR '{escaped_cmd}' /F | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'Échec schtasks' }}"
            );
            run_powershell_utf8(&create_task_script).map_err(|e| {
                format!("Impossible de créer la tâche différée pour « {name} » : {e}")
            })?;

            let remove_reg_script = format!(
                "Remove-ItemProperty -Path '{reg_path}' -Name '{escaped_name}' -ErrorAction Stop"
            );
            if let Err(e) = run_powershell_utf8(&remove_reg_script) {
                let _ = run_powershell_utf8(&format!(
                    "schtasks /Delete /TN '{task_name}' /F 2>$null | Out-Null"
                ));
                return Err(if location.starts_with("HKLM") {
                    format!("Droits administrateur requis pour modifier HKLM\\Run : {e}")
                } else {
                    format!("Impossible de retirer la clé de démarrage pour « {name} » : {e}")
                });
            }

            rollbacks.insert(
                entry_id.to_string(),
                BootRollbackRecord {
                    id: entry_id.to_string(),
                    name: name.to_string(),
                    command: real_command,
                    location: location.to_string(),
                    source_kind: "registry_run".into(),
                    action: BootAction::Defer,
                },
            );
            save_rollback_map(&rollbacks)?;

            Ok(BootActionResult {
                entry_id: entry_id.to_string(),
                action,
                success: true,
                message: format!(
                    "« {name} » est désormais différé de 90 secondes après l'ouverture de session (tâche {task_name})."
                ),
            })
        }
        BootAction::Restore => {
            let rec = rollbacks.get(entry_id).cloned().ok_or_else(|| {
                "Aucune sauvegarde rollback trouvée pour cette entrée.".to_string()
            })?;
            let orig_reg = if rec.location.starts_with("HKLM") {
                r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
            } else {
                r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
            };
            let escaped_orig_name = rec.name.replace('\'', "''");
            let escaped_orig_cmd = rec.command.replace('\'', "''");
            let orig_task = sanitize_task_name(&rec.name);
            let script = format!(
                r#"
schtasks /Delete /TN '{orig_task}' /F 2>$null | Out-Null
Set-ItemProperty -Path '{orig_reg}' -Name '{escaped_orig_name}' -Value '{escaped_orig_cmd}' -ErrorAction Stop
"#
            );
            run_powershell_utf8(&script)
                .map_err(|e| format!("Impossible de restaurer « {} » : {e}", rec.name))?;
            rollbacks.remove(entry_id);
            save_rollback_map(&rollbacks)?;
            Ok(BootActionResult {
                entry_id: entry_id.to_string(),
                action,
                success: true,
                message: format!("« {} » a été restauré dans son état d'origine.", rec.name),
            })
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn manage_boot_entry(
    entry_id: &str,
    name: &str,
    command: &str,
    location: &str,
    action: BootAction,
) -> Result<BootActionResult, String> {
    if !is_safe_boot_entry_name(name) {
        return Err("Sécurité : nom de service invalide.".into());
    }
    if action != BootAction::Restore
        && (is_protected_boot_entry(name) || is_protected_os_service(name))
    {
        return Err(format!(
            "Sécurité : le service essentiel « {name} » est protégé et ne peut pas être désactivé."
        ));
    }
    let mut rollbacks = load_rollback_map();
    match action {
        BootAction::Disable | BootAction::Defer => {
            let status = std::process::Command::new("systemctl")
                .args(["--user", "disable", name])
                .status();
            if let Ok(st) = status {
                if st.success() {
                    rollbacks.insert(
                        entry_id.to_string(),
                        BootRollbackRecord {
                            id: entry_id.to_string(),
                            name: name.to_string(),
                            command: command.to_string(),
                            location: location.to_string(),
                            source_kind: "systemd_service".into(),
                            action: action.clone(),
                        },
                    );
                    save_rollback_map(&rollbacks)?;
                    return Ok(BootActionResult {
                        entry_id: entry_id.to_string(),
                        action,
                        success: true,
                        message: format!("Service utilisateur « {name} » désactivé (restaurable)."),
                    });
                }
            }
            Err(format!(
                "Ce service système nécessite sudo : exécutez `sudo systemctl disable {name}`."
            ))
        }
        BootAction::Restore => {
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "enable", name])
                .status();
            rollbacks.remove(entry_id);
            save_rollback_map(&rollbacks)?;
            Ok(BootActionResult {
                entry_id: entry_id.to_string(),
                action,
                success: true,
                message: format!("Service « {name} » restauré."),
            })
        }
    }
}

#[cfg(target_os = "windows")]
fn visible_window_pids() -> HashSet<u32> {
    let script =
        "Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -ExpandProperty Id";
    let Ok(out) = run_powershell_utf8(script) else {
        return HashSet::new();
    };
    out.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

#[cfg(not(target_os = "windows"))]
fn visible_window_pids() -> HashSet<u32> {
    HashSet::new()
}

/// Détecte les processus gourmands en arrière-plan (RAM / CPU) sans fenêtre active.
pub fn scan_vampire_processes() -> VampireReport {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory().with_cpu(),
    );
    std::thread::sleep(Duration::from_millis(260));
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory().with_cpu(),
    );

    let visible_pids = visible_window_pids();
    let cpu_count = num_cpus_fallback(&sys).max(1) as f32;
    let my_pid = std::process::id();

    // Regroupe par nom d'exécutable pour éviter 15 lignes Chrome/Discord/SteamWebHelper
    struct GroupAgg {
        lead_pid: u32,
        lead_mem_mb: f32,
        name: String,
        total_mem_mb: f32,
        total_cpu: f32,
        has_visible_window: bool,
        instance_count: usize,
    }

    let mut grouped: HashMap<String, GroupAgg> = HashMap::new();

    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == my_pid || proc_.parent().map(|p| p.as_u32()) == Some(my_pid) {
            continue;
        }
        let name = proc_.name().to_string_lossy().to_string();
        if name.is_empty() || is_protected_system_process(&name) {
            continue;
        }

        let mem_mb = proc_.memory() as f32 / (1024.0 * 1024.0);
        let cpu = (proc_.cpu_usage() / cpu_count).clamp(0.0, 100.0);
        let is_visible = visible_pids.contains(&pid_u32);

        let key = name.to_lowercase();
        let entry = grouped.entry(key).or_insert(GroupAgg {
            lead_pid: pid_u32,
            lead_mem_mb: mem_mb,
            name: name.clone(),
            total_mem_mb: 0.0,
            total_cpu: 0.0,
            has_visible_window: false,
            instance_count: 0,
        });
        if mem_mb > entry.lead_mem_mb {
            entry.lead_pid = pid_u32;
            entry.lead_mem_mb = mem_mb;
        }
        entry.total_mem_mb += mem_mb;
        entry.total_cpu += cpu;
        entry.has_visible_window |= is_visible;
        entry.instance_count += 1;
    }

    let mut processes: Vec<VampireProcess> = grouped
        .into_values()
        .filter(|g| !g.has_visible_window && (g.total_mem_mb >= 60.0 || g.total_cpu >= 3.0))
        .map(|g| {
            let mem_rounded = (g.total_mem_mb * 10.0).round() / 10.0;
            let cpu_rounded = (g.total_cpu * 10.0).round() / 10.0;
            let impact = classify_vampire_impact(mem_rounded, cpu_rounded);
            let reason = if g.instance_count > 1 {
                format!(
                    "{} processus en arrière-plan sans fenêtre active · {:.0} Mo RAM",
                    g.instance_count, mem_rounded
                )
            } else {
                format!(
                    "Actif en arrière-plan sans fenêtre visible · {:.0} Mo RAM",
                    mem_rounded
                )
            };
            VampireProcess {
                pid: g.lead_pid,
                name: g.name,
                memory_mb: mem_rounded,
                cpu_percent: cpu_rounded,
                impact,
                reason,
                is_background: true,
                protected: false,
            }
        })
        .collect();

    processes.sort_by(|a, b| {
        b.memory_mb
            .partial_cmp(&a.memory_mb)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    processes.truncate(25);

    let total_vampire_ram_mb =
        (processes.iter().map(|p| p.memory_mb).sum::<f32>() * 10.0).round() / 10.0;

    VampireReport {
        generated_at: Utc::now(),
        os_family: current_os_family().into(),
        total_vampire_ram_mb,
        processes,
    }
}

fn num_cpus_fallback(sys: &System) -> usize {
    let n = sys.cpus().len();
    if n == 0 {
        std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
    } else {
        n
    }
}

pub fn terminate_vampire_process(pid: u32, name: &str) -> Result<ProcessKillResult, String> {
    if is_protected_system_process(name) {
        return Err(format!(
            "Arrêt refusé par sécurité : « {name} » est un processus système protégé."
        ));
    }

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);

    if let Some(proc_) = sys.process(Pid::from_u32(pid)) {
        let actual_name = proc_.name().to_string_lossy().to_string();
        if is_protected_system_process(&actual_name) {
            return Err(format!(
                "Arrêt refusé par sécurité : « {actual_name} » est un processus système protégé."
            ));
        }
        if proc_.kill() {
            return Ok(ProcessKillResult {
                pid,
                name: actual_name,
                success: true,
                message: format!("Processus « {name} » (PID {pid}) arrêté proprement."),
            });
        }
        return Err(format!(
            "Impossible d'arrêter « {name} » (PID {pid}) : droits insuffisants ou processus protégé."
        ));
    }

    Err(format!(
        "Le processus « {name} » (PID {pid}) n'est plus actif."
    ))
}
