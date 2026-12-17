use crate::domain::optimization::{
    is_protected_os_service, is_safe_appx_name, ActionSpec, SnapshotEntry,
};
use crate::domain::ports::{PlatformError, SystemBackendPort};
use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct WindowsBackend;

impl WindowsBackend {
    fn run_hidden(program: &str, args: &[&str]) -> Result<std::process::Output, PlatformError> {
        Ok(Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()?)
    }

    fn query_service_start_type(service: &str) -> Result<String, PlatformError> {
        let output = Self::run_hidden("sc.exe", &["qc", service])?;
        if !output.status.success() {
            return Ok("missing".to_string());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let upper = line.to_uppercase();
            if !upper.contains("START_TYPE") {
                continue;
            }
            if upper.contains("DISABLED") {
                return Ok("disabled".to_string());
            }
            if upper.contains("DEMAND_START") {
                return Ok("manual".to_string());
            }
            if upper.contains("AUTO_START") {
                return Ok("auto".to_string());
            }
        }
        Ok("unknown".to_string())
    }

    fn set_service_start_type(service: &str, desired: &str) -> Result<(), PlatformError> {
        if desired == "disabled" && is_protected_os_service(service) {
            return Err(PlatformError::CommandFailed(format!(
                "Sécurité : le service essentiel Windows « {service} » ne peut pas être désactivé."
            )));
        }
        let sc_mode = match desired {
            "disabled" => "disabled",
            "manual" => "demand",
            "auto" => "auto",
            other => {
                return Err(PlatformError::CommandFailed(format!(
                    "Mode de démarrage service inconnu : {other}"
                )));
            }
        };

        let start_arg = format!("start={sc_mode}");
        let output = Self::run_hidden("sc.exe", &["config", service, &start_arg])?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(format!(
                "sc config a échoué (droits administrateur requis ?) : {} {}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        if desired == "disabled" {
            let _ = Self::run_hidden("sc.exe", &["stop", service]);
        }
        Ok(())
    }

    fn query_registry(hive: &str, path: &str, value_name: &str) -> Result<String, PlatformError> {
        let full_key = format!("{hive}\\{path}");
        let output = Self::run_hidden("reg.exe", &["query", &full_key, "/v", value_name])?;
        if !output.status.success() {
            return Ok("unset".to_string());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if !line.contains(value_name) {
                continue;
            }
            if let Some(raw_val) = line.split_whitespace().last() {
                if let Some(hex) = raw_val.strip_prefix("0x") {
                    if let Ok(num) = u32::from_str_radix(hex, 16) {
                        return Ok(num.to_string());
                    }
                }
                return Ok(raw_val.to_string());
            }
        }
        Ok("unset".to_string())
    }

    fn write_registry(
        hive: &str,
        path: &str,
        value_name: &str,
        value_type: &str,
        value: &str,
    ) -> Result<(), PlatformError> {
        if !matches!(hive, "HKCU" | "HKLM")
            || path.trim().is_empty()
            || value_name.trim().is_empty()
        {
            return Err(PlatformError::CommandFailed(
                "Sécurité : cible registre invalide ou incomplète.".into(),
            ));
        }
        let full_key = format!("{hive}\\{path}");
        if value == "unset" {
            let _ = Self::run_hidden("reg.exe", &["delete", &full_key, "/v", value_name, "/f"]);
            return Ok(());
        }
        let reg_type = match value_type.to_lowercase().as_str() {
            "dword" => "REG_DWORD",
            _ => "REG_SZ",
        };
        let output = Self::run_hidden(
            "reg.exe",
            &[
                "add", &full_key, "/v", value_name, "/t", reg_type, "/d", value, "/f",
            ],
        )?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    fn query_appx(package_name: &str) -> Result<String, PlatformError> {
        if !is_safe_appx_name(package_name) {
            return Err(PlatformError::CommandFailed(
                "Nom de paquet AppX invalide.".into(),
            ));
        }
        let script = format!(
            "if (Get-AppxPackage -Name '{package_name}' -ErrorAction SilentlyContinue) {{ 'installed' }} else {{ 'absent' }}"
        );
        let output = Self::run_hidden(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )?;
        let result = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(if result.is_empty() {
            "unknown".to_string()
        } else {
            result
        })
    }

    fn remove_appx(package_name: &str) -> Result<(), PlatformError> {
        if !is_safe_appx_name(package_name) {
            return Err(PlatformError::CommandFailed(
                "Nom de paquet AppX invalide.".into(),
            ));
        }
        let script = format!(
            "Get-AppxPackage -Name '{package_name}' | Remove-AppxPackage -ErrorAction Stop"
        );
        let output = Self::run_hidden(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }
}

impl SystemBackendPort for WindowsBackend {
    fn is_elevated(&self) -> bool {
        Self::run_hidden("net.exe", &["session"])
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn read_state(&self, action: &ActionSpec) -> Result<String, PlatformError> {
        match action {
            ActionSpec::Service { target, .. } => Self::query_service_start_type(target),
            ActionSpec::Registry {
                hive,
                path,
                value_name,
                ..
            } => Self::query_registry(hive, path, value_name),
            ActionSpec::Appx { target, .. } => Self::query_appx(target),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }

    fn apply_action(&self, action: &ActionSpec) -> Result<(), PlatformError> {
        match action {
            ActionSpec::Service {
                target,
                desired_state,
            } => Self::set_service_start_type(target, desired_state),
            ActionSpec::Registry {
                hive,
                path,
                value_name,
                value_type,
                desired_value,
            } => Self::write_registry(hive, path, value_name, value_type, desired_value),
            ActionSpec::Appx {
                target,
                desired_state,
            } if desired_state == "absent" => Self::remove_appx(target),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }

    fn revert_entry(&self, entry: &SnapshotEntry) -> Result<(), PlatformError> {
        match &entry.action {
            ActionSpec::Service { target, .. } => {
                Self::set_service_start_type(target, &entry.previous_state)
            }
            ActionSpec::Registry {
                hive,
                path,
                value_name,
                value_type,
                ..
            } => Self::write_registry(hive, path, value_name, value_type, &entry.previous_state),
            ActionSpec::Appx { target, .. } => Err(PlatformError::CommandFailed(format!(
                "Réinstallation AppX manuelle requise via le Microsoft Store pour {target}"
            ))),
            _ => Err(PlatformError::UnsupportedAction),
        }
    }
}
