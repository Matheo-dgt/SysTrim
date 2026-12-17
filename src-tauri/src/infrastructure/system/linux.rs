use crate::domain::optimization::{is_protected_os_service, ActionSpec, SnapshotEntry};
use crate::domain::ports::{PlatformError, SystemBackendPort};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub struct LinuxBackend;

impl LinuxBackend {
    fn run_cmd(program: &str, args: &[&str]) -> Result<std::process::Output, PlatformError> {
        Ok(Command::new(program).args(args).output()?)
    }

    fn query_systemd_unit(unit: &str) -> Result<String, PlatformError> {
        let output = Self::run_cmd("systemctl", &["is-enabled", unit])?;
        let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(if state.is_empty() {
            "missing".to_string()
        } else {
            state
        })
    }

    fn set_systemd_unit(unit: &str, desired: &str) -> Result<(), PlatformError> {
        if desired == "disabled" && is_protected_os_service(unit) {
            return Err(PlatformError::CommandFailed(format!(
                "Sécurité : le service essentiel Linux « {unit} » ne peut pas être désactivé."
            )));
        }
        let subcommand = match desired {
            "disabled" => "disable",
            "enabled" => "enable",
            other => {
                return Err(PlatformError::CommandFailed(format!(
                    "État systemd non pris en charge : {other}"
                )));
            }
        };
        let output = Self::run_cmd("systemctl", &[subcommand, "--now", unit])?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(format!(
                "systemctl {subcommand} a échoué (droits root requis ?) : {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    fn query_sysctl(key: &str) -> Result<String, PlatformError> {
        let output = Self::run_cmd("sysctl", &["-n", key])?;
        if !output.status.success() {
            return Ok("unknown".to_string());
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn apply_sysctl(key: &str, value: &str) -> Result<(), PlatformError> {
        let assignment = format!("{key}={value}");
        let output = Self::run_cmd("sysctl", &["-w", &assignment])?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(format!(
                "sysctl -w a échoué (droits root requis) : {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    fn query_cleanup(target: &str) -> Result<String, PlatformError> {
        match target {
            "user_thumbnails" => {
                let cache = dirs::cache_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("thumbnails");
                Ok(if cache.exists() { "present" } else { "clean" }.to_string())
            }
            "journald_vacuum_200m" => Ok("ready".to_string()),
            _ => Ok("unknown".to_string()),
        }
    }

    fn run_cleanup(target: &str) -> Result<(), PlatformError> {
        match target {
            "journald_vacuum_200m" => {
                let output = Self::run_cmd("journalctl", &["--vacuum-size=200M"])?;
                if !output.status.success() {
                    return Err(PlatformError::CommandFailed(
                        String::from_utf8_lossy(&output.stderr).trim().to_string(),
                    ));
                }
                Ok(())
            }
            "user_thumbnails" => {
                let Some(base) = dirs::cache_dir() else {
                    return Err(PlatformError::CommandFailed(
                        "Impossible de localiser XDG_CACHE_HOME : nettoyage annulé par sécurité."
                            .into(),
                    ));
                };
                let cache = base.join("thumbnails");
                if let Ok(meta) = fs::symlink_metadata(&cache) {
                    if meta.file_type().is_symlink() {
                        return Err(PlatformError::CommandFailed(
                            "Sécurité : le dossier thumbnails est un lien symbolique et ne sera pas supprimé."
                                .into(),
                        ));
                    }
                    if meta.is_dir() {
                        fs::remove_dir_all(&cache)?;
                    }
                }
                Ok(())
            }
            _ => Err(PlatformError::UnsupportedAction),
        }
    }
}

impl SystemBackendPort for LinuxBackend {
    fn is_elevated(&self) -> bool {
        Self::run_cmd("id", &["-u"])
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|uid| uid.trim() == "0")
            .unwrap_or(false)
    }

    fn read_state(&self, action: &ActionSpec) -> Result<String, PlatformError> {
        match action {
            ActionSpec::Service { target, .. } => Self::query_systemd_unit(target),
            ActionSpec::Sysctl { target, .. } => Self::query_sysctl(target),
            ActionSpec::Cleanup { target, .. } => Self::query_cleanup(target),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }

    fn apply_action(&self, action: &ActionSpec) -> Result<(), PlatformError> {
        match action {
            ActionSpec::Service {
                target,
                desired_state,
            } => Self::set_systemd_unit(target, desired_state),
            ActionSpec::Sysctl {
                target,
                desired_value,
            } => Self::apply_sysctl(target, desired_value),
            ActionSpec::Cleanup { target, .. } => Self::run_cleanup(target),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }

    fn revert_entry(&self, entry: &SnapshotEntry) -> Result<(), PlatformError> {
        match &entry.action {
            ActionSpec::Service { target, .. } => {
                Self::set_systemd_unit(target, &entry.previous_state)
            }
            ActionSpec::Sysctl { target, .. } => Self::apply_sysctl(target, &entry.previous_state),
            ActionSpec::Cleanup { .. } => Ok(()),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }
}
