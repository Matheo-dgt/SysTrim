use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Moderate,
    Breaking,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Telemetry,
    Bloatware,
    Services,
    Performance,
    Cleanup,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionSpec {
    Service {
        target: String,
        desired_state: String,
    },
    Registry {
        hive: String,
        path: String,
        value_name: String,
        value_type: String,
        desired_value: String,
    },
    Appx {
        target: String,
        desired_state: String,
    },
    Sysctl {
        target: String,
        desired_value: String,
    },
    Cleanup {
        target: String,
        desired_state: String,
    },
}

impl ActionSpec {
    pub fn desired_summary(&self) -> String {
        match self {
            ActionSpec::Service { desired_state, .. } => desired_state.clone(),
            ActionSpec::Registry { desired_value, .. } => desired_value.clone(),
            ActionSpec::Appx { desired_state, .. } => desired_state.clone(),
            ActionSpec::Sysctl { desired_value, .. } => desired_value.clone(),
            ActionSpec::Cleanup { desired_state, .. } => desired_state.clone(),
        }
    }

    pub fn target_label(&self) -> String {
        match self {
            ActionSpec::Service { target, .. } => format!("service:{target}"),
            ActionSpec::Registry {
                hive,
                path,
                value_name,
                ..
            } => format!("{hive}\\{path}\\{value_name}"),
            ActionSpec::Appx { target, .. } => format!("appx:{target}"),
            ActionSpec::Sysctl { target, .. } => format!("sysctl:{target}"),
            ActionSpec::Cleanup { target, .. } => format!("cleanup:{target}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: RuleCategory,
    pub risk: RiskLevel,
    pub description: String,
    pub breaks_what: String,
    pub estimated_ram_mb: u32,
    pub requires_admin: bool,
    pub action: ActionSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleStatus {
    #[serde(flatten)]
    pub rule: Rule,
    pub current_state: String,
    pub already_applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffItem {
    pub rule_id: String,
    pub rule_name: String,
    pub target: String,
    pub risk: RiskLevel,
    pub requires_admin: bool,
    pub before: String,
    pub after: String,
    pub will_change: bool,
    pub breaks_what: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub rule_id: String,
    pub rule_name: String,
    pub action: ActionSpec,
    pub previous_state: String,
    pub applied_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub os: String,
    pub label: String,
    pub entries: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub snapshot_id: Option<String>,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_family: String,
    pub os_name: String,
    pub os_version: String,
    pub hostname: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub process_count: usize,
    pub is_elevated: bool,
}

/// Liste dure des services essentiels Windows/Linux qu'il est STRICTEMENT interdit de désactiver.
pub fn is_protected_os_service(service_name: &str) -> bool {
    let lower = service_name.trim().to_lowercase();
    let stem = lower.strip_suffix(".service").unwrap_or(&lower);
    matches!(
        stem,
        // Services vitaux Windows (sécurité, réseau, noyau, démarrage, mises à jour)
        "windefend"
            | "mpssvc"
            | "bfe"
            | "securityhealthservice"
            | "rpcss"
            | "dcomlaunch"
            | "lsm"
            | "samss"
            | "eventlog"
            | "dhcp"
            | "dnscache"
            | "nsi"
            | "netman"
            | "wlansvc"
            | "plugplay"
            | "power"
            | "profsvc"
            | "wuauserv"
            | "trustedinstaller"
            | "cryptsvc"
            | "audiosrv"
            | "audioendpointbuilder"
            // Services vitaux Linux
            | "systemd-journald"
            | "systemd-udevd"
            | "systemd-logind"
            | "systemd-resolved"
            | "dbus"
            | "dbus-broker"
            | "networkmanager"
            | "networking"
            | "sshd"
            | "ssh"
            | "polkit"
            | "gdm"
            | "sddm"
            | "lightdm"
    )
}

/// Valide un identifiant de paquet AppX contre toute injection PowerShell.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn is_safe_appx_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_essential_windows_and_linux_services() {
        assert!(is_protected_os_service("WinDefend"));
        assert!(is_protected_os_service("mpssvc"));
        assert!(is_protected_os_service("RpcSs"));
        assert!(is_protected_os_service("NetworkManager.service"));
        assert!(is_protected_os_service("systemd-journald"));

        assert!(!is_protected_os_service("DiagTrack"));
        assert!(!is_protected_os_service("ModemManager.service"));
    }

    #[test]
    fn validates_appx_names_against_injection() {
        assert!(is_safe_appx_name("Microsoft.BingNews"));
        assert!(is_safe_appx_name("Clipchamp.Clipchamp"));
        assert!(!is_safe_appx_name("Microsoft.BingNews'; calc.exe; '"));
        assert!(!is_safe_appx_name(""));
    }
}
