use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheck {
    pub id: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutdatedPackage {
    pub name: String,
    pub package_id: String,
    pub installed_version: String,
    pub available_version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDetails {
    pub package_id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub install_date: Option<String>,
    pub last_used: Option<String>,
    pub last_used_source: String,
    pub install_location: Option<String>,
    pub estimated_size_mb: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverInfo {
    pub device_name: String,
    pub provider: String,
    pub device_class: String,
    pub version: String,
    pub driver_date: String,
    pub age_months: Option<i64>,
    pub is_old: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverUpdateResult {
    pub device_name: String,
    pub status: String, // "updated" | "up_to_date" | "needs_admin" | "error"
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub process_name: String,
    pub exposed_externally: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditReport {
    pub generated_at: DateTime<Utc>,
    pub os_family: String,
    pub security_score: u8,
    pub hygiene_checks: Vec<SecurityCheck>,
    pub outdated_packages: Vec<OutdatedPackage>,
    pub drivers: Vec<DriverInfo>,
    pub listening_ports: Vec<ListeningPort>,
}

pub fn compute_security_score(
    checks: &[SecurityCheck],
    outdated_count: usize,
    old_driver_count: usize,
    exposed_port_count: usize,
) -> u8 {
    let mut score: i32 = 100;

    for check in checks {
        match check.status {
            CheckStatus::Fail => score -= 18,
            CheckStatus::Warn => score -= 8,
            CheckStatus::Pass | CheckStatus::Unknown => {}
        }
    }

    score -= (outdated_count.min(10) as i32) * 2;
    score -= (old_driver_count.min(4) as i32) * 4;
    if exposed_port_count > 5 {
        score -= 6;
    }

    score.clamp(0, 100) as u8
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn calculate_age_months(date_str: &str, today: NaiveDate) -> Option<i64> {
    let parsed = NaiveDate::parse_from_str(date_str.trim(), "%Y-%m-%d").ok()?;
    let days = (today - parsed).num_days();
    if days < 0 {
        return Some(0);
    }
    Some(days / 30)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn parse_winget_upgrade_output(stdout: &str) -> Vec<OutdatedPackage> {
    let mut results = Vec::new();
    let mut in_table = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("----") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if line
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
            && !line.contains('.')
        {
            break;
        }

        let cols: Vec<&str> = line
            .split("  ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        if cols.len() >= 4 {
            let package_id = cols[1].to_string();
            let installed_version = cols[2].to_string();
            let available_version = cols[3].to_string();
            if package_id.contains('.') && installed_version != available_version {
                results.push(OutdatedPackage {
                    name: cols[0].to_string(),
                    package_id,
                    installed_version,
                    available_version,
                    source: cols.get(4).copied().unwrap_or("winget").to_string(),
                });
            }
        }
    }

    results
}

pub fn is_safe_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// Empêche la désinstallation accidentelle de runtimes critiques (VC++, .NET, WebView2, DirectX) ou pilotes matériels.
pub fn is_protected_package_id(id: &str) -> bool {
    let lower = id.trim().to_lowercase();
    lower.starts_with("microsoft.vcredist")
        || lower.starts_with("microsoft.dotnet")
        || lower.starts_with("microsoft.edgewebview2")
        || lower.starts_with("microsoft.directx")
        || lower.starts_with("microsoft.windowsappruntime")
        || lower.starts_with("microsoft.vclibs")
        || lower.starts_with("microsoft.ui.xaml")
        || lower.contains("displaydriver")
        || lower.contains("graphicsdriver")
        || lower.contains("chipset")
        || lower.contains("physx")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bounded_security_score() {
        let checks = vec![
            SecurityCheck {
                id: "a".into(),
                name: "A".into(),
                status: CheckStatus::Pass,
                detail: "".into(),
                recommendation: "".into(),
            },
            SecurityCheck {
                id: "b".into(),
                name: "B".into(),
                status: CheckStatus::Fail,
                detail: "".into(),
                recommendation: "".into(),
            },
        ];
        assert_eq!(compute_security_score(&checks, 2, 1, 2), 74);
    }

    #[test]
    fn parses_winget_upgrade_table_cleanly() {
        let sample = "\
Name               Id                  Version   Available  Source
------------------------------------------------------------------
7-Zip 24.08        7zip.7zip           24.08     24.09      winget
Git                Git.Git             2.45.0    2.47.1     winget
2 upgrades available.
";
        let pkgs = parse_winget_upgrade_output(sample);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].package_id, "7zip.7zip");
        assert_eq!(pkgs[1].available_version, "2.47.1");
    }

    #[test]
    fn validates_package_id_against_injection() {
        assert!(is_safe_package_id("Mozilla.Firefox"));
        assert!(!is_safe_package_id("Mozilla.Firefox && calc.exe"));
        assert!(!is_safe_package_id(""));
    }

    #[test]
    fn protects_critical_runtimes_from_uninstall() {
        assert!(is_protected_package_id("Microsoft.VCRedist.2015+.x64"));
        assert!(is_protected_package_id("Microsoft.EdgeWebView2Runtime"));
        assert!(is_protected_package_id("Microsoft.DotNet.DesktopRuntime.8"));
        assert!(!is_protected_package_id("7zip.7zip"));
        assert!(!is_protected_package_id("Mozilla.Firefox"));
    }

    #[test]
    fn calculates_driver_age_in_months() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 15).unwrap();
        assert_eq!(calculate_age_months("2025-06-15", today), Some(18));
    }
}
