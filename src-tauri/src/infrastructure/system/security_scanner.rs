#[cfg(target_os = "windows")]
use crate::domain::security::systrim_firewall_rule_name;
use crate::domain::security::{
    classify_listening_port, compute_security_score, is_protected_firewall_port,
    is_protected_package_id, is_safe_package_id, normalize_firewall_protocol, CheckStatus,
    DriverInfo, DriverUpdateResult, ListeningPort, OutdatedPackage, PackageDetails,
    PortFirewallResult, PortRiskLevel, SecurityAuditReport, SecurityCheck,
};
use chrono::Utc;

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
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Impossible d'exécuter winget : {e}"))?;

        if output.status.success() {
            return Ok(format!("Paquet {package_id} mis à jour via winget."));
        }
        Err(format!(
            "Échec winget pour {package_id} : {} {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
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

pub fn uninstall_single_package(package_id: &str) -> Result<String, String> {
    if !is_safe_package_id(package_id) {
        return Err("Identifiant de paquet invalide.".into());
    }
    if is_protected_package_id(package_id) {
        return Err(format!(
            "Sécurité : « {package_id} » est un composant système ou runtime critique et ne peut pas être désinstallé depuis SysTrim."
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let output = Command::new("winget")
            .args([
                "uninstall",
                "--id",
                package_id,
                "--exact",
                "--silent",
                "--accept-source-agreements",
            ])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Impossible d'exécuter winget : {e}"))?;

        if output.status.success() {
            return Ok(format!("Paquet {package_id} désinstallé via winget."));
        }
        Err(format!(
            "Échec de désinstallation winget pour {package_id} : {} {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    #[cfg(target_os = "linux")]
    {
        Err(format!(
            "Sous Linux, exécutez la désinstallation via votre gestionnaire de paquets (ex. sudo apt remove {package_id})."
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err("OS non supporté.".into())
    }
}

/// Bloque un port exposé en entrée via le pare-feu natif (Windows Defender Firewall / Linux UFW).
/// Réversible en 1 clic via `unblock_listening_port` sans arrêter de service OS.
pub fn block_listening_port(protocol: &str, port: u16) -> Result<PortFirewallResult, String> {
    let proto = normalize_firewall_protocol(protocol).ok_or_else(|| {
        "Protocole réseau invalide (seuls TCP et UDP sont pris en charge).".to_string()
    })?;
    if port == 0 || is_protected_firewall_port(port) {
        return Err(format!(
            "Sécurité : le port vital {port}/{proto} ne peut pas être bloqué."
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let rule_name = systrim_firewall_rule_name(proto, port);
        let name_arg = format!("name={rule_name}");
        let proto_arg = format!("protocol={proto}");
        let port_arg = format!("localport={port}");

        // Supprime une éventuelle règle SysTrim existante pour rester idempotent
        let _ = Command::new("netsh.exe")
            .args(["advfirewall", "firewall", "delete", "rule", &name_arg])
            .creation_flags(0x0800_0000)
            .output();

        let output = Command::new("netsh.exe")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &name_arg,
                "dir=in",
                "action=block",
                &proto_arg,
                &port_arg,
                "enable=yes",
            ])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Impossible d'exécuter netsh.exe : {e}"))?;

        if output.status.success() {
            return Ok(PortFirewallResult {
                protocol: proto.to_string(),
                port,
                blocked: true,
                message: format!(
                    "Port {proto} {port} bloqué en entrée par le pare-feu Windows (règle « {rule_name} »). Déblocable en 1 clic."
                ),
            });
        }

        let err_detail = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Err(format!(
            "Droits administrateur requis pour ajouter une règle pare-feu sur le port {port}/{proto} (lancez SysTrim en administrateur). {err_detail}"
        ))
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let spec = format!("{port}/{}", proto.to_ascii_lowercase());
        let output = Command::new("ufw")
            .args(["deny", "in", &spec])
            .output()
            .map_err(|_| {
                format!("UFW indisponible : exécutez manuellement `sudo ufw deny in {spec}`.")
            })?;
        if output.status.success() {
            return Ok(PortFirewallResult {
                protocol: proto.to_string(),
                port,
                blocked: true,
                message: format!("Port {spec} bloqué en entrée via UFW."),
            });
        }
        Err(format!(
            "Droits root requis : exécutez `sudo ufw deny in {spec}`."
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err("Pare-feu non pris en charge sur cet OS.".into())
    }
}

/// Supprime la règle pare-feu créée par SysTrim pour un port donné (rollback 1 clic).
pub fn unblock_listening_port(protocol: &str, port: u16) -> Result<PortFirewallResult, String> {
    let proto = normalize_firewall_protocol(protocol)
        .ok_or_else(|| "Protocole réseau invalide.".to_string())?;
    if port == 0 {
        return Err("Numéro de port invalide.".into());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let rule_name = systrim_firewall_rule_name(proto, port);
        let name_arg = format!("name={rule_name}");
        let output = Command::new("netsh.exe")
            .args(["advfirewall", "firewall", "delete", "rule", &name_arg])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Impossible d'exécuter netsh.exe : {e}"))?;

        if output.status.success() {
            return Ok(PortFirewallResult {
                protocol: proto.to_string(),
                port,
                blocked: false,
                message: format!(
                    "Règle pare-feu « {rule_name} » supprimée : le port {proto} {port} est débloqué."
                ),
            });
        }
        Err(format!(
            "Droits administrateur requis pour supprimer la règle « {rule_name} » (lancez SysTrim en administrateur)."
        ))
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let spec = format!("{port}/{}", proto.to_ascii_lowercase());
        let output = Command::new("ufw")
            .args(["delete", "deny", "in", &spec])
            .output()
            .map_err(|_| {
                format!("UFW indisponible : exécutez `sudo ufw delete deny in {spec}`.")
            })?;
        if output.status.success() {
            return Ok(PortFirewallResult {
                protocol: proto.to_string(),
                port,
                blocked: false,
                message: format!("Règle UFW supprimée pour le port {spec}."),
            });
        }
        Err(format!(
            "Droits root requis : exécutez `sudo ufw delete deny in {spec}`."
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err("Pare-feu non pris en charge sur cet OS.".into())
    }
}

pub fn trigger_driver_update(device_name: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        // Ouvre directement la page officielle Windows Update (Mises à jour facultatives / Pilotes)
        let status = Command::new("cmd.exe")
            .args([
                "/C",
                "start",
                "",
                "ms-settings:windowsupdate-optionalupdates",
            ])
            .creation_flags(0x0800_0000)
            .status()
            .map_err(|e| format!("Impossible d'ouvrir Windows Update : {e}"))?;

        if status.success() {
            return Ok(format!(
                "Windows Update (Mises à jour facultatives / Pilotes) ouvert pour « {device_name} »."
            ));
        }
        Err("Impossible d'ouvrir les paramètres Windows Update.".into())
    }

    #[cfg(target_os = "linux")]
    {
        Ok(format!(
            "Sous Linux, exécutez `sudo fwupdmgr refresh && sudo fwupdmgr update` (ou votre gestionnaire de paquets) pour mettre à jour « {device_name} »."
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err(format!("Non supporté sur cet OS ({device_name})."))
    }
}

/// Recherche et tente d'installer un pilote officiel via l'API Windows Update (COM) pour un périphérique donné.
pub fn install_driver_update_for_device(device_name: &str) -> DriverUpdateResult {
    #[cfg(target_os = "windows")]
    {
        use serde::Deserialize;

        let safe_name: String = device_name
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
            .take(64)
            .collect();
        let trimmed_name = safe_name.trim();
        let tokens: Vec<&str> = trimmed_name
            .split_whitespace()
            .filter(|t| {
                let l = t.to_lowercase();
                l.len() >= 3
                    && !matches!(
                        l.as_str(),
                        "intel"
                            | "amd"
                            | "nvidia"
                            | "microsoft"
                            | "realtek"
                            | "generic"
                            | "standard"
                            | "usb"
                            | "pci"
                            | "controller"
                            | "device"
                            | "adapter"
                    )
            })
            .take(3)
            .collect();

        if tokens.is_empty() {
            return DriverUpdateResult {
                device_name: device_name.to_string(),
                status: "needs_admin".into(),
                message: "Nom de périphérique trop générique pour un appariement automatique sûr : ouvrez Windows Update pour vérifier manuellement.".into(),
            };
        }

        let ps_tokens = tokens
            .iter()
            .map(|t| format!("'{}'", t.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");

        let script = format!(
            r#"$tokens = @({ps_tokens})
try {{
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and Type='Driver'")
    $matching = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $result.Updates) {{
        $title = [string]$u.Title
        $model = if ($u.DriverModel) {{ [string]$u.DriverModel }} else {{ '' }}
        $combined = "$title $model"
        # Sécurité hardware : ne JAMAIS flasher automatiquement un BIOS / UEFI / Firmware système
        if ($combined -match 'Firmware|BIOS|UEFI|Microcode') {{
            continue
        }}
        $allMatch = $true
        foreach ($tk in $tokens) {{
            if ($combined -notlike "*$tk*") {{
                $allMatch = $false
                break
            }}
        }}
        if ($allMatch) {{
            $matching.Add($u) | Out-Null
        }}
    }}
    if ($matching.Count -eq 0) {{
        [PSCustomObject]@{{ status='up_to_date'; message='Aucun pilote plus récent publié sur Windows Update pour ce périphérique.' }} | ConvertTo-Json -Compress
        exit 0
    }}
    if ($matching.Count -gt 1) {{
        [PSCustomObject]@{{ status='needs_admin'; message="Plusieurs pilotes candidats détectés ($($matching.Count)) : par sécurité, sélectionnez-le manuellement dans Windows Update." }} | ConvertTo-Json -Compress
        exit 0
    }}
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $matching
    $dl = $downloader.Download()
    if ($dl.ResultCode -ne 2) {{
        [PSCustomObject]@{{ status='needs_admin'; message='Mise à jour détectée sur Windows Update : lancez SysTrim en administrateur ou ouvrez Windows Update pour installer.' }} | ConvertTo-Json -Compress
        exit 0
    }}
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $matching
    $inst = $installer.Install()
    if ($inst.ResultCode -eq 2) {{
        [PSCustomObject]@{{ status='updated'; message="Pilote officiel téléchargé et installé ($($matching.Count) paquet)." }} | ConvertTo-Json -Compress
    }} else {{
        [PSCustomObject]@{{ status='needs_admin'; message='Téléchargé, mais droits administrateur ou redémarrage requis pour finaliser.' }} | ConvertTo-Json -Compress
    }}
}} catch {{
    [PSCustomObject]@{{ status='needs_admin'; message="Windows Update nécessite des droits administrateur pour télécharger/installer automatiquement." }} | ConvertTo-Json -Compress
}}"#
        );

        #[derive(Deserialize)]
        struct RawWu {
            status: String,
            message: String,
        }

        if let Some(parsed) =
            run_powershell(&script).and_then(|s| serde_json::from_str::<RawWu>(&s).ok())
        {
            return DriverUpdateResult {
                device_name: device_name.to_string(),
                status: parsed.status,
                message: parsed.message,
            };
        }

        DriverUpdateResult {
            device_name: device_name.to_string(),
            status: "error".into(),
            message: "Impossible d'interroger Windows Update.".into(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        DriverUpdateResult {
            device_name: device_name.to_string(),
            status: "up_to_date".into(),
            message:
                "Sous Linux, utilisez `sudo fwupdmgr update` ou votre gestionnaire de paquets."
                    .into(),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        DriverUpdateResult {
            device_name: device_name.to_string(),
            status: "error".into(),
            message: "OS non supporté.".into(),
        }
    }
}

pub fn inspect_package_details(name: &str, package_id: &str) -> PackageDetails {
    if !is_safe_package_id(package_id) {
        return PackageDetails {
            package_id: package_id.to_string(),
            name: name.to_string(),
            publisher: None,
            install_date: None,
            last_used: None,
            last_used_source: "Identifiant invalide".into(),
            install_location: None,
            estimated_size_mb: None,
        };
    }

    #[cfg(target_os = "windows")]
    {
        inspect_windows_package_details(name, package_id)
    }

    #[cfg(target_os = "linux")]
    {
        inspect_linux_package_details(name, package_id)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        PackageDetails {
            package_id: package_id.to_string(),
            name: name.to_string(),
            publisher: None,
            install_date: None,
            last_used: None,
            last_used_source: "Non supporté sur cet OS".into(),
            install_location: None,
            estimated_size_mb: None,
        }
    }
}

#[cfg(target_os = "windows")]
fn inspect_windows_package_details(name: &str, package_id: &str) -> PackageDetails {
    use serde::Deserialize;

    // Nettoyage basique du nom pour recherche dans le registre Uninstall
    let safe_search: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(40)
        .collect();
    let short_term = safe_search
        .split_whitespace()
        .next()
        .unwrap_or(&safe_search);

    let script = format!(
        r#"$term = '{short_term}'
$paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$match = Get-ItemProperty $paths -ErrorAction SilentlyContinue |
    Where-Object {{ $_.DisplayName -and ($_.DisplayName -like "*$term*") }} |
    Select-Object -First 1

$lastUsed = $null
$source = 'Non détectée (Windows Prefetch nécessite le mode administrateur)'
$loc = if ($match -and $match.InstallLocation) {{ [string]$match.InstallLocation }} else {{ $null }}

# 1. Tenter Windows Prefetch (très fiable si lancé en Admin)
try {{
    $pf = Get-ChildItem 'C:\Windows\Prefetch' -Filter "*$term*.pf" -ErrorAction Stop |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($pf) {{
        $lastUsed = $pf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        $source = 'Windows Prefetch'
    }}
}} catch {{}}

# 2. Fallback : dernier accès de l'exécutable dans InstallLocation
if (-not $lastUsed -and $loc -and (Test-Path $loc)) {{
    $exe = Get-ChildItem $loc -Filter '*.exe' -File -ErrorAction SilentlyContinue |
        Sort-Object LastAccessTime -Descending | Select-Object -First 1
    if ($exe) {{
        $lastUsed = $exe.LastAccessTime.ToString('yyyy-MM-dd HH:mm')
        $source = 'Dernier accès fichier (.exe)'
    }}
}}

$instDate = $null
if ($match -and $match.InstallDate -and $match.InstallDate.Length -eq 8) {{
    $d = $match.InstallDate
    $instDate = "$($d.Substring(0,4))-$($d.Substring(4,2))-$($d.Substring(6,2))"
}}
$sizeMb = if ($match -and $match.EstimatedSize) {{ [Math]::Round([double]$match.EstimatedSize / 1024.0, 1) }} else {{ $null }}

[PSCustomObject]@{{
    publisher = if ($match) {{ $match.Publisher }} else {{ $null }}
    install_date = $instDate
    last_used = $lastUsed
    last_used_source = $source
    install_location = $loc
    estimated_size_mb = $sizeMb
}} | ConvertTo-Json -Compress"#
    );

    #[derive(Deserialize)]
    struct RawDetails {
        publisher: Option<String>,
        install_date: Option<String>,
        last_used: Option<String>,
        last_used_source: Option<String>,
        install_location: Option<String>,
        estimated_size_mb: Option<f32>,
    }

    let parsed: Option<RawDetails> =
        run_powershell(&script).and_then(|s| serde_json::from_str(&s).ok());
    if let Some(d) = parsed {
        return PackageDetails {
            package_id: package_id.to_string(),
            name: name.to_string(),
            publisher: d.publisher,
            install_date: d.install_date,
            last_used: d.last_used,
            last_used_source: d.last_used_source.unwrap_or_else(|| "Non détectée".into()),
            install_location: d.install_location,
            estimated_size_mb: d.estimated_size_mb,
        };
    }

    PackageDetails {
        package_id: package_id.to_string(),
        name: name.to_string(),
        publisher: None,
        install_date: None,
        last_used: None,
        last_used_source: "Non détectée".into(),
        install_location: None,
        estimated_size_mb: None,
    }
}

#[cfg(target_os = "linux")]
fn inspect_linux_package_details(name: &str, package_id: &str) -> PackageDetails {
    use chrono::DateTime;
    use std::fs;
    use std::process::Command;

    let bin_path = Command::new("which")
        .arg(package_id)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    let last_used = bin_path
        .as_deref()
        .and_then(|p| fs::metadata(p).ok())
        .and_then(|m| m.accessed().ok())
        .map(|st| {
            let dt: DateTime<Utc> = st.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        });

    PackageDetails {
        package_id: package_id.to_string(),
        name: name.to_string(),
        publisher: None,
        install_date: None,
        last_used,
        last_used_source: if bin_path.is_some() {
            "Dernier accès binaire (atime)".into()
        } else {
            "Binaire non trouvé dans le PATH".into()
        },
        install_location: bin_path,
        estimated_size_mb: None,
    }
}

#[cfg(target_os = "windows")]
fn run_powershell(script: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let utf8_script = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &utf8_script])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "windows")]
fn collect_windows_hygiene() -> Vec<SecurityCheck> {
    use serde::Deserialize;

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
            recommendation: "Réactivez Windows Defender.".into(),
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
            recommendation: "Réactivez le pare-feu sur tous les profils réseau.".into(),
        }
    });

    checks.push(match raw.uac_enabled {
        Some(true) => SecurityCheck {
            id: "win.uac".into(),
            name: "Contrôle de compte utilisateur (UAC)".into(),
            status: CheckStatus::Pass,
            detail: "Activé.".into(),
            recommendation: "Aucune action requise.".into(),
        },
        Some(false) => SecurityCheck {
            id: "win.uac".into(),
            name: "Contrôle de compte utilisateur (UAC)".into(),
            status: CheckStatus::Fail,
            detail: "L'UAC est désactivé.".into(),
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
            recommendation: "Activez Secure Boot si vous n'utilisez pas de noyau non signé.".into(),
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
            detail: "SMBv1 est activé (protocole vulnérable).".into(),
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
    use crate::domain::security::parse_winget_upgrade_output;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let Ok(output) = Command::new("winget")
        .args(["upgrade", "--accept-source-agreements"])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return Vec::new();
    };
    parse_winget_upgrade_output(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "windows")]
fn collect_windows_drivers() -> Vec<DriverInfo> {
    use crate::domain::security::calculate_age_months;
    use serde::Deserialize;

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
            let is_old = !d.provider.eq_ignore_ascii_case("Microsoft")
                && age_months.map(|m| m >= 18).unwrap_or(false);
            DriverInfo {
                device_name: d.device_name,
                provider: d.provider,
                device_class: d.device_class,
                version: d.version,
                driver_date: d.driver_date,
                age_months,
                is_old,
                note: if is_old {
                    Some("Pilote de plus de 18 mois : vérifiez Windows Update ou le site constructeur.".into())
                } else {
                    None
                },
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
fn collect_windows_systrim_blocked_ports() -> std::collections::HashSet<(String, u16)> {
    let mut blocked = std::collections::HashSet::new();
    let script = r#"Get-NetFirewallRule -DisplayName 'SysTrim_Block_*' -ErrorAction SilentlyContinue |
    Where-Object { $_.Enabled -eq 'True' } |
    Select-Object -ExpandProperty DisplayName"#;

    let Some(stdout) = run_powershell(script) else {
        return blocked;
    };
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SysTrim_Block_") {
            if let Some((proto, port_str)) = rest.split_once('_') {
                if let Ok(port) = port_str.parse::<u16>() {
                    blocked.insert((proto.to_ascii_uppercase(), port));
                }
            }
        }
    }
    blocked
}

#[cfg(target_os = "windows")]
fn collect_windows_listening_ports() -> Vec<ListeningPort> {
    use serde::Deserialize;

    let blocked_set = collect_windows_systrim_blocked_ports();
    let script = r#"$conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 35 |
    ForEach-Object {
        $proc = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        [PSCustomObject]@{
            protocol = 'TCP'
            address = $_.LocalAddress
            port = [int]$_.LocalPort
            process_name = if ($proc) { $proc } else { "PID $($_.OwningProcess)" }
        }
    }
if (-not $conns) { '[]' } else { $conns | ConvertTo-Json -Compress }"#;

    #[derive(Deserialize)]
    struct RawPort {
        protocol: String,
        address: String,
        port: u16,
        process_name: String,
    }

    let Some(stdout) = run_powershell(script) else {
        return Vec::new();
    };
    if stdout.is_empty() || stdout == "[]" {
        return Vec::new();
    }

    let raw_ports: Vec<RawPort> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<RawPort>(&stdout)
            .map(|p| vec![p])
            .unwrap_or_default()
    };

    let mut ports: Vec<ListeningPort> = raw_ports
        .into_iter()
        .map(|p| {
            let is_blocked = blocked_set.contains(&(p.protocol.to_ascii_uppercase(), p.port));
            classify_listening_port(p.protocol, p.address, p.port, p.process_name, is_blocked)
        })
        .collect();

    ports.sort_by_key(|p| {
        (
            match p.risk_level {
                PortRiskLevel::CriticalExposed => 0,
                PortRiskLevel::WarnExposed => 1,
                PortRiskLevel::SafeLocal => 2,
            },
            p.port,
        )
    });
    ports
}

#[cfg(target_os = "linux")]
fn collect_linux_hygiene() -> Vec<SecurityCheck> {
    use std::fs;
    use std::process::Command;

    let mut checks = Vec::new();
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
            detail: "Aucun pare-feu actif détecté (ou droits root nécessaires).".into(),
            recommendation: "Activez UFW (`sudo ufw enable`).".into(),
        }
    });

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
                detail: "`PermitRootLogin yes` est actif.".into(),
                recommendation: "Passez `PermitRootLogin no` dans /etc/ssh/sshd_config.".into(),
            }
        } else {
            SecurityCheck {
                id: "linux.ssh_root".into(),
                name: "Accès SSH root direct".into(),
                status: CheckStatus::Pass,
                detail: "La connexion root directe n'est pas autorisée.".into(),
                recommendation: "Aucune action requise.".into(),
            }
        });
    }

    checks
}

#[cfg(target_os = "linux")]
fn collect_linux_outdated_packages() -> Vec<OutdatedPackage> {
    use std::process::Command;

    let Ok(output) = Command::new("apt").args(["list", "--upgradable"]).output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut pkgs = Vec::new();
    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let name = parts[0].split('/').next().unwrap_or(parts[0]).to_string();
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
                available_version: parts[1].to_string(),
                source: "apt".into(),
            });
        }
    }
    pkgs
}

#[cfg(target_os = "linux")]
fn collect_linux_drivers_and_firmware() -> Vec<DriverInfo> {
    use std::process::Command;

    let Ok(out) = Command::new("uname").arg("-r").output() else {
        return Vec::new();
    };
    vec![DriverInfo {
        device_name: "Noyau Linux (Kernel)".into(),
        provider: "Linux".into(),
        device_class: "Kernel".into(),
        version: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        driver_date: "".into(),
        age_months: None,
        is_old: false,
        note: Some(
            "Vérifiez les mises à jour firmware UEFI/SSD via `fwupdmgr get-updates`.".into(),
        ),
    }]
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
            if let Some((addr, port_str)) = cols[4].rsplit_once(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    ports.push(classify_listening_port(
                        cols[0].to_uppercase(),
                        addr.to_string(),
                        port,
                        "service".into(),
                        false,
                    ));
                }
            }
        }
    }
    ports.sort_by_key(|p| {
        (
            match p.risk_level {
                PortRiskLevel::CriticalExposed => 0,
                PortRiskLevel::WarnExposed => 1,
                PortRiskLevel::SafeLocal => 2,
            },
            p.port,
        )
    });
    ports
}
