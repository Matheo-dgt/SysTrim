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

/// Calcule un score transparent et déterministe sur 100 à partir des contrôles réels.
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

    // Pénalité plafonnée pour les logiciels obsolètes et pilotes anciens
    score -= (outdated_count.min(10) as i32) * 2;
    score -= (old_driver_count.min(4) as i32) * 4;
    if exposed_port_count > 5 {
        score -= 6;
    }

    score.clamp(0, 100) as u8
}

/// Calcule l'ancienneté approximative en mois d'une date ISO `YYYY-MM-DD`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn calculate_age_months(date_str: &str, today: NaiveDate) -> Option<i64> {
    let parsed = NaiveDate::parse_from_str(date_str.trim(), "%Y-%m-%d").ok()?;
    let days = (today - parsed).num_days();
    if days < 0 {
        return Some(0);
    }
    Some(days / 30)
}

/// Parse la sortie tabulaire de `winget upgrade` de façon robuste.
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
        // Fin de tableau (ex. "5 mises à niveau disponibles." / "5 upgrades available.")
        if line
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
            && !line.contains('.')
        {
            break;
        }

        // Colonnes séparées par 2+ espaces : Name | Id | Version | Available | Source
        let cols: Vec<&str> = line
            .split("  ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        if cols.len() >= 4 {
            let name = cols[0].to_string();
            let package_id = cols[1].to_string();
            let installed_version = cols[2].to_string();
            let available_version = cols[3].to_string();
            let source = cols.get(4).copied().unwrap_or("winget").to_string();

            if package_id.contains('.') && installed_version != available_version {
                results.push(OutdatedPackage {
                    name,
                    package_id,
                    installed_version,
                    available_version,
                    source,
                });
            }
        }
    }

    results
}

/// Valide un identifiant de paquet avant de le passer à `winget` ou au gestionnaire système.
pub fn is_safe_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

pub fn run_audit() -> Result<SecurityAuditReport, String> {
    #[cfg(target_os = "windows")]
    {
        let hygiene_checks = collect_windows_hygiene();
        let outdated_packages = collect_windows_outdated_packages();
        let drivers = collect_windows_drivers();
        let listening_ports = collect_windows_listening_ports();

        let old_drivers = drivers.iter().filter(|d| d.is_old).count();
        let exposed_ports = listening_ports
            .iter()
            .filter(|p| p.exposed_externally)
            .count();
        let security_score = compute_security_score(
            &hygiene_checks,
            outdated_packages.len(),
            old_drivers,
            exposed_ports,
        );

        Ok(SecurityAuditReport {
            generated_at: Utc::now(),
            os_family: "windows".into(),
            security_score,
            hygiene_checks,
            outdated_packages,
            drivers,
            listening_ports,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let hygiene_checks = collect_linux_hygiene();
        let outdated_packages = collect_linux_outdated_packages();
        let drivers = collect_linux_drivers_and_firmware();
        let listening_ports = collect_linux_listening_ports();

        let old_drivers = drivers.iter().filter(|d| d.is_old).count();
        let exposed_ports = listening_ports
            .iter()
            .filter(|p| p.exposed_externally)
            .count();
        let security_score = compute_security_score(
            &hygiene_checks,
            outdated_packages.len(),
            old_drivers,
            exposed_ports,
        );

        Ok(SecurityAuditReport {
            generated_at: Utc::now(),
            os_family: "linux".into(),
            security_score,
            hygiene_checks,
            outdated_packages,
            drivers,
            listening_ports,
        })
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Ok(SecurityAuditReport {
            generated_at: Utc::now(),
            os_family: "unsupported".into(),
            security_score: 100,
            hygiene_checks: vec![],
            outdated_packages: vec![],
            drivers: vec![],
            listening_ports: vec![],
        })
    }
}

pub fn upgrade_single_package(package_id: &str) -> Result<String, String> {
    if !is_safe_package_id(package_id) {
        return Err("Identifiant de paquet invalide.".into());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = Command::new("winget")
            .args([
                "upgrade",
                "--id",
                package_id,
                "--exact",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Impossible d'exécuter winget : {e}"))?;

        if output.status.success() {
            Ok(format!("Paquet {package_id} mis à jour via winget."))
        } else {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            Err(format!("Échec winget pour {package_id} : {out} {err}"))
        }
    }

    #[cfg(target_os = "linux")]
    {
        Err(format!(
            "Sous Linux, exécutez la mise à jour avec votre gestionnaire de paquets (ex. sudo apt install --only-upgrade {package_id})."
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err("OS non supporté.".into())
    }
}

// ============================================================================
// Implémentation Windows
// ============================================================================

#[cfg(target_os = "windows")]
fn run_powershell(script: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "windows")]
fn collect_windows_hygiene() -> Vec<SecurityCheck> {
    let script = r#"$res = [PSCustomObject]@{
    defender_rt = $null
    firewall_off = @()
    uac_enabled = $null
    secure_boot = $null
    smbv1_enabled = $false
}
try { $mp = Get-MpComputerStatus -ErrorAction Stop; $res.defender_rt = [bool]$mp.RealTimeProtectionEnabled } catch {}
try { $fw = Get-NetFirewallProfile -ErrorAction Stop; $res.firewall_off = @($fw | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name) } catch {}
try { $uac = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA; $res.uac_enabled = ($uac -eq 1) } catch {}
try { $res.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch {}
try { $smb = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name SMB1 -ErrorAction Stop).SMB1; if ($smb -eq 1) { $res.smbv1_enabled = $true } } catch {}
$res | ConvertTo-Json -Compress"#;

    #[derive(Deserialize)]
    struct WinHygieneRaw {
        defender_rt: Option<bool>,
        firewall_off: Option<Vec<String>>,
        uac_enabled: Option<bool>,
        secure_boot: Option<bool>,
        smbv1_enabled: Option<bool>,
    }

    let raw: WinHygieneRaw = run_powershell(script)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(WinHygieneRaw {
            defender_rt: None,
            firewall_off: None,
            uac_enabled: None,
            secure_boot: None,
            smbv1_enabled: None,
        });

    let mut checks = Vec::new();

    checks.push(match raw.defender_rt {
        Some(true) => SecurityCheck {
            id: "win.defender".into(),
            name: "Protection temps réel Windows Defender".into(),
            status: CheckStatus::Pass,
            detail: "Active sur ce poste.".into(),
            recommendation: "Aucune action requise.".into(),
        },
        Some(false) => SecurityCheck {
            id: "win.defender".into(),
            name: "Protection temps réel Windows Defender".into(),
            status: CheckStatus::Fail,
            detail: "La protection temps réel Defender est désactivée.".into(),
            recommendation: "Réactivez Windows Defender (ou vérifiez qu'un autre antivirus légitime prend le relais).".into(),
        },
        None => SecurityCheck {
            id: "win.defender".into(),
            name: "Protection temps réel Windows Defender".into(),
            status: CheckStatus::Unknown,
            detail: "Impossible de lire l'état de Defender (ou antivirus tiers actif).".into(),
            recommendation: "Vérifiez dans Sécurité Windows.".into(),
        },
    });

    let off_profiles = raw.firewall_off.unwrap_or_default();
    checks.push(if off_profiles.is_empty() {
        SecurityCheck {
            id: "win.firewall".into(),
            name: "Pare-feu Windows (Domaine, Privé, Public)".into(),
            status: CheckStatus::Pass,
            detail: "Tous les profils du pare-feu sont actifs.".into(),
            recommendation: "Aucune action requise.".into(),
        }
    } else {
        SecurityCheck {
            id: "win.firewall".into(),
            name: "Pare-feu Windows (Domaine, Privé, Public)".into(),
            status: CheckStatus::Fail,
            detail: format!("Profil(s) désactivé(s) : {}.", off_profiles.join(", ")),
            recommendation: "Réactivez le pare-feu sur tous les profils réseau, surtout en Wi-Fi public.".into(),
        }
    });

    checks.push(match raw.uac_enabled {
        Some(true) => SecurityCheck {
            id: "win.uac".into(),
            name: "Contrôle de compte utilisateur (UAC)".into(),
            status: CheckStatus::Pass,
            detail: "Activé (demande de confirmation avant élévation).".into(),
            recommendation: "Aucune action requise.".into(),
        },
        Some(false) => SecurityCheck {
            id: "win.uac".into(),
            name: "Contrôle de compte utilisateur (UAC)".into(),
            status: CheckStatus::Fail,
            detail: "L'UAC est désactivé : tout programme peut s'exécuter en administrateur silencieusement.".into(),
            recommendation: "Réactivez EnableLUA = 1 dans les paramètres UAC.".into(),
        },
        None => SecurityCheck {
            id: "win.uac".into(),
            name: "Contrôle de compte utilisateur (UAC)".into(),
            status: CheckStatus::Unknown,
            detail: "État UAC non lisible.".into(),
            recommendation: "Vérifiez dans le Panneau de configuration.".into(),
        },
    });

    checks.push(match raw.secure_boot {
        Some(true) => SecurityCheck {
            id: "win.secure_boot".into(),
            name: "Démarrage sécurisé (Secure Boot UEFI)".into(),
            status: CheckStatus::Pass,
            detail: "Activé dans le firmware UEFI.".into(),
            recommendation: "Aucune action requise.".into(),
        },
        Some(false) => SecurityCheck {
            id: "win.secure_boot".into(),
            name: "Démarrage sécurisé (Secure Boot UEFI)".into(),
            status: CheckStatus::Warn,
            detail: "Secure Boot est désactivé dans le BIOS/UEFI.".into(),
            recommendation:
                "Activez Secure Boot si vous n'avez pas besoin de démarrer des noyaux non signés."
                    .into(),
        },
        None => SecurityCheck {
            id: "win.secure_boot".into(),
            name: "Démarrage sécurisé (Secure Boot UEFI)".into(),
            status: CheckStatus::Unknown,
            detail: "Nécessite des droits administrateur ou un mode UEFI pour être lu.".into(),
            recommendation: "Relancez en administrateur pour vérifier Secure Boot.".into(),
        },
    });

    checks.push(if raw.smbv1_enabled == Some(true) {
        SecurityCheck {
            id: "win.smbv1".into(),
            name: "Protocole obsolète SMBv1".into(),
            status: CheckStatus::Fail,
            detail: "SMBv1 est activé (protocole vulnérable aux ransomwares type WannaCry).".into(),
            recommendation: "Désactivez SMBv1 dans les fonctionnalités Windows.".into(),
        }
    } else {
        SecurityCheck {
            id: "win.smbv1".into(),
            name: "Protocole obsolète SMBv1".into(),
            status: CheckStatus::Pass,
            detail: "SMBv1 est désactivé.".into(),
            recommendation: "Aucune action requise.".into(),
        }
    });

    checks
}

#[cfg(target_os = "windows")]
fn collect_windows_outdated_packages() -> Vec<OutdatedPackage> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(output) = Command::new("winget")
        .args(["upgrade", "--accept-source-agreements"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_winget_upgrade_output(&stdout)
}

#[cfg(target_os = "windows")]
fn collect_windows_drivers() -> Vec<DriverInfo> {
    let script = r#"$drivers = Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
    Where-Object { $_.DeviceClass -in @('Display','Net','MEDIA','SCSIAdapter','Bluetooth') -and $_.DeviceName -and $_.DriverVersion } |
    Select-Object -First 25 |
    ForEach-Object {
        $d = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { '' }
        [PSCustomObject]@{
            device_name = $_.DeviceName
            provider = if ($_.DriverProviderName) { $_.DriverProviderName } else { 'Inconnu' }
            device_class = $_.DeviceClass
            version = $_.DriverVersion
            driver_date = $d
        }
    }
if (-not $drivers) { '[]' } else { $drivers | ConvertTo-Json -Compress }"#;

    #[derive(Deserialize)]
    struct RawDriver {
        device_name: String,
        provider: String,
        device_class: String,
        version: String,
        driver_date: String,
    }

    let Some(stdout) = run_powershell(script) else {
        return Vec::new();
    };
    if stdout.is_empty() || stdout == "[]" {
        return Vec::new();
    }

    let parsed: Vec<RawDriver> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<RawDriver>(&stdout)
            .map(|d| vec![d])
            .unwrap_or_default()
    };

    let today = Utc::now().date_naive();
    let mut list: Vec<DriverInfo> = parsed
        .into_iter()
        .map(|d| {
            let age_months = calculate_age_months(&d.driver_date, today);
            let is_microsoft_generic = d.provider.eq_ignore_ascii_case("Microsoft");
            let is_old = !is_microsoft_generic && age_months.map(|m| m >= 18).unwrap_or(false);
            let note = if is_old {
                Some(
                    "Pilote de plus de 18 mois : vérifiez Windows Update ou le site constructeur."
                        .into(),
                )
            } else {
                None
            };
            DriverInfo {
                device_name: d.device_name,
                provider: d.provider,
                device_class: d.device_class,
                version: d.version,
                driver_date: d.driver_date,
                age_months,
                is_old,
                note,
            }
        })
        .collect();

    list.sort_by(|a, b| {
        b.is_old
            .cmp(&a.is_old)
            .then_with(|| b.age_months.cmp(&a.age_months))
    });
    list
}

#[cfg(target_os = "windows")]
fn collect_windows_listening_ports() -> Vec<ListeningPort> {
    let script = r#"$conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 30 |
    ForEach-Object {
        $proc = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        [PSCustomObject]@{
            protocol = 'TCP'
            address = $_.LocalAddress
            port = [int]$_.LocalPort
            process_name = if ($proc) { $proc } else { "PID $($_.OwningProcess)" }
            exposed_externally = ($_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::')
        }
    }
if (-not $conns) { '[]' } else { $conns | ConvertTo-Json -Compress }"#;

    let Some(stdout) = run_powershell(script) else {
        return Vec::new();
    };
    if stdout.is_empty() || stdout == "[]" {
        return Vec::new();
    }

    let mut ports: Vec<ListeningPort> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<ListeningPort>(&stdout)
            .map(|p| vec![p])
            .unwrap_or_default()
    };

    ports.sort_by(|a, b| {
        b.exposed_externally
            .cmp(&a.exposed_externally)
            .then_with(|| a.port.cmp(&b.port))
    });
    ports
}

// ============================================================================
// Implémentation Linux
// ============================================================================

#[cfg(target_os = "linux")]
fn collect_linux_hygiene() -> Vec<SecurityCheck> {
    use std::fs;
    use std::process::Command;

    let mut checks = Vec::new();

    // 1. Pare-feu (ufw ou firewalld)
    let ufw_active = Command::new("ufw")
        .arg("status")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: active"))
        .unwrap_or(false);
    let firewalld_active = Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "running")
        .unwrap_or(false);

    checks.push(if ufw_active || firewalld_active {
        SecurityCheck {
            id: "linux.firewall".into(),
            name: "Pare-feu local (UFW / firewalld)".into(),
            status: CheckStatus::Pass,
            detail: "Un pare-feu local est actif.".into(),
            recommendation: "Aucune action requise.".into(),
        }
    } else {
        SecurityCheck {
            id: "linux.firewall".into(),
            name: "Pare-feu local (UFW / firewalld)".into(),
            status: CheckStatus::Warn,
            detail: "Aucun pare-feu actif détecté (ou droits root nécessaires pour ufw status)."
                .into(),
            recommendation: "Activez UFW (`sudo ufw enable`) sur un ordinateur portable.".into(),
        }
    });

    // 2. Configuration SSH si présente
    if let Ok(sshd) = fs::read_to_string("/etc/ssh/sshd_config") {
        let root_yes = sshd.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.eq_ignore_ascii_case("PermitRootLogin yes")
        });
        checks.push(if root_yes {
            SecurityCheck {
                id: "linux.ssh_root".into(),
                name: "Accès SSH root direct".into(),
                status: CheckStatus::Fail,
                detail: "`PermitRootLogin yes` est actif dans /etc/ssh/sshd_config.".into(),
                recommendation:
                    "Passez `PermitRootLogin no` et privilégiez l'authentification par clé SSH."
                        .into(),
            }
        } else {
            SecurityCheck {
                id: "linux.ssh_root".into(),
                name: "Accès SSH root direct".into(),
                status: CheckStatus::Pass,
                detail: "La connexion root par mot de passe n'est pas autorisée.".into(),
                recommendation: "Aucune action requise.".into(),
            }
        });
    }

    checks
}

#[cfg(target_os = "linux")]
fn collect_linux_outdated_packages() -> Vec<OutdatedPackage> {
    use std::process::Command;

    // Essaie apt (Debian/Ubuntu)
    if let Ok(output) = Command::new("apt").args(["list", "--upgradable"]).output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut pkgs = Vec::new();
            for line in stdout.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let name = parts[0].split('/').next().unwrap_or(parts[0]).to_string();
                    let available = parts[1].to_string();
                    let installed = line
                        .split("from: ")
                        .nth(1)
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or("installé")
                        .to_string();
                    pkgs.push(OutdatedPackage {
                        name: name.clone(),
                        package_id: name,
                        installed_version: installed,
                        available_version: available,
                        source: "apt".into(),
                    });
                }
            }
            return pkgs;
        }
    }

    Vec::new()
}

#[cfg(target_os = "linux")]
fn collect_linux_drivers_and_firmware() -> Vec<DriverInfo> {
    use std::process::Command;

    let mut list = Vec::new();
    if let Ok(out) = Command::new("uname").arg("-r").output() {
        let kernel = String::from_utf8_lossy(&out.stdout).trim().to_string();
        list.push(DriverInfo {
            device_name: "Noyau Linux (Kernel)".into(),
            provider: "Linux".into(),
            device_class: "Kernel".into(),
            version: kernel,
            driver_date: "".into(),
            age_months: None,
            is_old: false,
            note: Some(
                "Vérifiez les mises à jour firmware UEFI/SSD via `fwupdmgr get-updates`.".into(),
            ),
        });
    }
    list
}

#[cfg(target_os = "linux")]
fn collect_linux_listening_ports() -> Vec<ListeningPort> {
    use std::process::Command;

    let Ok(out) = Command::new("ss").args(["-tuln"]).output() else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut ports = Vec::new();
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 {
            let proto = cols[0].to_uppercase();
            let local = cols[4];
            if let Some((addr, port_str)) = local.rsplit_once(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    let exposed = addr == "0.0.0.0" || addr == "*" || addr == "[::]";
                    ports.push(ListeningPort {
                        protocol: proto,
                        address: addr.to_string(),
                        port,
                        process_name: "service".into(),
                        exposed_externally: exposed,
                    });
                }
            }
        }
    }
    ports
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
        // 100 - 18 (1 fail) - 4 (2 outdated) - 4 (1 old driver) = 74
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
    fn calculates_driver_age_in_months() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 15).unwrap();
        assert_eq!(calculate_age_months("2025-06-15", today), Some(18));
    }
}
