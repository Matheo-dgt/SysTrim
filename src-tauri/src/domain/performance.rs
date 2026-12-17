use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BootImpact {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub source_kind: String, // "registry_run" | "startup_folder" | "systemd_service"
    pub impact: BootImpact,
    pub estimated_ms: Option<u64>,
    pub enabled: bool,
    pub deferred: bool,
    pub can_rollback: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootProfileReport {
    pub generated_at: DateTime<Utc>,
    pub os_family: String,
    pub total_boot_seconds: Option<f32>,
    pub firmware_seconds: Option<f32>,
    pub os_seconds: Option<f32>,
    pub measurement_source: String,
    pub entries: Vec<BootEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BootAction {
    Disable,
    Defer,
    Restore,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootActionResult {
    pub entry_id: String,
    pub action: BootAction,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VampireProcess {
    pub pid: u32,
    pub name: String,
    pub memory_mb: f32,
    pub cpu_percent: f32,
    pub impact: BootImpact,
    pub reason: String,
    pub is_background: bool,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VampireReport {
    pub generated_at: DateTime<Utc>,
    pub os_family: String,
    pub total_vampire_ram_mb: f32,
    pub processes: Vec<VampireProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessKillResult {
    pub pid: u32,
    pub name: String,
    pub success: bool,
    pub message: String,
}

/// Garde-fou métier : interdit d'arrêter les processus critiques de Windows ou Linux.
pub fn is_protected_system_process(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "system"
            | "idle"
            | "registry"
            | "smss"
            | "csrss"
            | "wininit"
            | "services"
            | "lsass"
            | "lsaiso"
            | "svchost"
            | "winlogon"
            | "dwm"
            | "explorer"
            | "fontdrvhost"
            | "sihost"
            | "taskhostw"
            | "ctfmon"
            | "conhost"
            | "runtimebroker"
            | "searchindexer"
            | "msmpeng"
            | "mpdefendercoreservice"
            | "securityhealthservice"
            | "nissrv"
            | "avp"
            | "mbamservice"
            | "bdagent"
            | "egui"
            | "ekrn"
            | "mcshield"
            | "audiodg"
            | "spoolsv"
            | "memory compression"
            | "systrim"
            | "msedgewebview2"
            | "shellexperiencehost"
            | "startmenuexperiencehost"
            | "textinputhost"
            | "searchhost"
            | "searchapp"
            | "lockapp"
            | "smartscreen"
            | "wudfhost"
            | "dashost"
            | "dllhost"
            | "nvdisplay.container"
            | "nvcontainer"
            | "amdrsserv"
            | "igfxem"
            | "igfxtray"
            | "igfxcuiservice"
            | "rtkauduservice64"
            | "wlanext"
            | "vmmem"
            | "vmmemwsl"
            | "wslservice"
            | "vgtray"
            | "vgc"
            | "easyanticheat"
            | "systemd"
            | "init"
            | "kthreadd"
            | "dbus-daemon"
            | "dbus-broker"
            | "networkmanager"
            | "xorg"
            | "xwayland"
            | "wayland"
            | "gnome-shell"
            | "plasmashell"
            | "kwin_wayland"
            | "kwin_x11"
            | "pipewire"
            | "pulseaudio"
            | "sshd"
            | "journald"
            | "systemd-journald"
            | "systemd-udevd"
            | "systemd-logind"
    )
}

pub fn classify_vampire_impact(memory_mb: f32, cpu_percent: f32) -> BootImpact {
    if memory_mb >= 450.0 || cpu_percent >= 12.0 {
        BootImpact::High
    } else if memory_mb >= 180.0 || cpu_percent >= 4.0 {
        BootImpact::Medium
    } else {
        BootImpact::Low
    }
}

/// Empêche de désactiver ou différer des entrées de démarrage essentielles à la sécurité ou à l'OS.
pub fn is_protected_boot_entry(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    lower.contains("securityhealth")
        || lower.contains("windowsdefender")
        || lower.contains("windefend")
        || lower.contains("ctfmon")
        || lower.contains("rtkauduservice")
        || lower.contains("realtek")
        || lower.contains("systemd-journald")
        || lower.contains("systemd-udevd")
        || lower.contains("systemd-logind")
        || lower.contains("networkmanager")
        || lower.contains("dbus")
        || lower.contains("polkit")
}

/// Vérifie qu'un nom d'entrée de démarrage ne contient aucun caractère de contrôle ou méta-caractère shell dangereux.
pub fn is_safe_boot_entry_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 160
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\0' | '`' | '$' | ';' | '|'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_windows_and_linux_processes() {
        assert!(is_protected_system_process("lsass.exe"));
        assert!(is_protected_system_process("CSRSS.EXE"));
        assert!(is_protected_system_process("dwm.exe"));
        assert!(is_protected_system_process("systemd"));
        assert!(is_protected_system_process("SysTrim.exe"));
        assert!(is_protected_system_process("msedgewebview2.exe"));
        assert!(is_protected_system_process("NVDisplay.Container.exe"));
        assert!(is_protected_system_process("ShellExperienceHost.exe"));

        assert!(!is_protected_system_process("Discord.exe"));
        assert!(!is_protected_system_process("Spotify.exe"));
        assert!(!is_protected_system_process("steamwebhelper.exe"));
    }

    #[test]
    fn classifies_vampire_impact_thresholds() {
        assert_eq!(classify_vampire_impact(600.0, 0.5), BootImpact::High);
        assert_eq!(classify_vampire_impact(90.0, 15.0), BootImpact::High);
        assert_eq!(classify_vampire_impact(220.0, 1.0), BootImpact::Medium);
        assert_eq!(classify_vampire_impact(95.0, 0.2), BootImpact::Low);
    }

    #[test]
    fn protects_essential_boot_entries_and_blocks_injection_names() {
        assert!(is_protected_boot_entry("SecurityHealth"));
        assert!(is_protected_boot_entry("WindowsDefender"));
        assert!(is_protected_boot_entry("NetworkManager.service"));
        assert!(!is_protected_boot_entry("Discord"));
        assert!(!is_protected_boot_entry("Steam"));

        assert!(is_safe_boot_entry_name("Discord"));
        assert!(is_safe_boot_entry_name("OneDrive Setup"));
        assert!(!is_safe_boot_entry_name("Bad; calc.exe"));
        assert!(!is_safe_boot_entry_name("Bad$(whoami)"));
    }
}
