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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortRiskLevel {
    CriticalExposed,
    WarnExposed,
    SafeLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub process_name: String,
    pub exposed_externally: bool,
    pub risk_level: PortRiskLevel,
    pub service_hint: String,
    pub risk_reason: String,
    pub can_block: bool,
    pub blocked_by_systrim: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CveSeverity {
    Critical,
    High,
    Medium,
    Low,
    None,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveEntry {
    pub id: String,
    pub severity: CveSeverity,
    pub cvss_score: Option<f32>,
    pub description: String,
    pub reference_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageVulnerabilityReport {
    pub package_id: String,
    pub name: String,
    pub highest_severity: CveSeverity,
    pub cves: Vec<CveEntry>,
    pub ai_summary: Option<String>,
    pub source: String, // "nvd_and_ai" | "nvd" | "ai_estimate" | "clean"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortFirewallResult {
    pub protocol: String,
    pub port: u16,
    pub blocked: bool,
    pub message: String,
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

/// Ports vitaux réseau/authentification/VPN qui ne doivent jamais être bloqués par erreur.
pub fn is_protected_firewall_port(port: u16) -> bool {
    matches!(
        port,
        53 | 67 | 68 | 88 | 123 | 389 | 500 | 546 | 547 | 636 | 4500
    )
}

/// Indique si le port est un port RPC dynamique éphémère (>= 49152) d'un processus noyau Windows.
fn is_ephemeral_core_os_port(port: u16, process_name: &str) -> bool {
    if port < 49152 {
        return false;
    }
    let lower = process_name.trim().to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "lsass" | "wininit" | "services" | "smss" | "csrss" | "svchost" | "system" | "spoolsv"
    )
}

/// Normalise un protocole réseau autorisé pour le pare-feu (`TCP` ou `UDP` uniquement).
pub fn normalize_firewall_protocol(proto: &str) -> Option<&'static str> {
    match proto.trim().to_ascii_uppercase().as_str() {
        "TCP" => Some("TCP"),
        "UDP" => Some("UDP"),
        _ => None,
    }
}

/// Nom canonique déterministe d'une règle pare-feu créée par SysTrim (permet un rollback exact).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn systrim_firewall_rule_name(protocol: &str, port: u16) -> String {
    format!("SysTrim_Block_{}_{}", protocol.to_ascii_uppercase(), port)
}

/// Classification cybersécurité d'un port en écoute (Rouge = exposé risqué / inutile, Orange = LAN à vérifier, Vert = local uniquement).
pub fn classify_listening_port(
    protocol: String,
    address: String,
    port: u16,
    process_name: String,
    blocked_by_systrim: bool,
) -> ListeningPort {
    let addr_trim = address.trim();
    let exposed_externally = matches!(addr_trim, "0.0.0.0" | "::" | "*" | "[::]")
        || (!addr_trim.starts_with("127.")
            && addr_trim != "::1"
            && addr_trim != "[::1]"
            && !addr_trim.eq_ignore_ascii_case("localhost"));

    let (service_hint, critical_reason, warn_reason): (&str, Option<&str>, &str) = match port {
        445 => (
            "SMB / Partage de fichiers Windows",
            Some("Port 445 exposé sur tout le réseau : cible privilégiée des ransomwares et attaques latérales. Inutile sur un PC sans partage de fichiers."),
            "SMB local uniquement.",
        ),
        135 => (
            "Microsoft RPC (Endpoint Mapper)",
            Some("Port RPC 135 exposé sur le réseau : surface d'attaque Windows classique inutilement joignable depuis le LAN."),
            "RPC local uniquement.",
        ),
        137..=139 => (
            "NetBIOS (partage hérité)",
            Some("Protocole NetBIOS hérité exposé sur le réseau : obsolète et exploitable pour la reconnaissance réseau."),
            "NetBIOS local.",
        ),
        3389 => (
            "RDP (Bureau à distance)",
            Some("Bureau à distance (RDP) exposé : vecteur majeur d'intrusion par force brute si non protégé par VPN."),
            "RDP local.",
        ),
        21 => (
            "FTP (non chiffré)",
            Some("Serveur FTP en clair exposé sur le réseau : identifiants et données transitent sans chiffrement."),
            "FTP local.",
        ),
        23 => (
            "Telnet (non chiffré)",
            Some("Telnet exposé : protocole non chiffré critique, à fermer immédiatement."),
            "Telnet local.",
        ),
        22 => (
            "SSH (accès distant)",
            Some("Serveur SSH exposé sur toutes les interfaces : vérifiez qu'il est indispensable et protégé par clé."),
            "SSH local.",
        ),
        5900 => (
            "VNC (contrôle d'écran)",
            Some("Port VNC 5900 exposé : permet la prise de contrôle graphique à distance s'il est mal protégé."),
            "VNC local.",
        ),
        5985 | 5986 => (
            "WinRM (administration distante)",
            Some("Administration PowerShell à distance (WinRM) exposée : inutile sur un poste personnel."),
            "WinRM local.",
        ),
        2375 => (
            "Docker API (non chiffrée)",
            Some("API Docker TCP sans TLS exposée : équivaut à un accès administrateur/root complet sur la machine."),
            "Docker local.",
        ),
        1433 | 3306 | 5432 | 6379 | 27017 => (
            "Base de données (SQL / Redis / Mongo)",
            Some("Base de données exposée sur le réseau au lieu de 127.0.0.1 : risque élevé d'exfiltration ou d'accès non autorisé."),
            "Base de données locale (sécurisé).",
        ),
        80 | 443 | 3000 | 4200 | 5173 | 8000 | 8080 | 8443 => (
            "Serveur Web / Dev",
            None,
            "Serveur web/développement accessible depuis le réseau local (LAN) : vérifiez si l'exposition externe est voulue.",
        ),
        5353 | 5355 => (
            "Découverte réseau (mDNS / LLMNR)",
            None,
            "Service de découverte locale (mDNS/LLMNR) : normal sur un réseau domestique, à éviter sur Wi-Fi public.",
        ),
        _ => (
            "Service applicatif",
            None,
            "Port exposé sur le réseau local : vérifiez que ce processus a réellement besoin d'accepter des connexions entrantes.",
        ),
    };

    let is_ephemeral_os = is_ephemeral_core_os_port(port, &process_name);

    let (risk_level, risk_reason) = if !exposed_externally {
        (
            PortRiskLevel::SafeLocal,
            "Écoute uniquement sur la boucle locale (127.0.0.1 / ::1) : non joignable depuis l'extérieur.".to_string(),
        )
    } else if is_ephemeral_os {
        (
            PortRiskLevel::SafeLocal,
            "Port RPC dynamique éphémère géré automatiquement par Windows (change à chaque redémarrage, bloqué par défaut par le pare-feu Windows)."
                .to_string(),
        )
    } else if let Some(crit) = critical_reason {
        (PortRiskLevel::CriticalExposed, crit.to_string())
    } else {
        (PortRiskLevel::WarnExposed, warn_reason.to_string())
    };

    let can_block = exposed_externally && !is_protected_firewall_port(port) && !is_ephemeral_os;

    ListeningPort {
        protocol,
        address,
        port,
        process_name,
        exposed_externally,
        risk_level,
        service_hint: service_hint.to_string(),
        risk_reason,
        can_block,
        blocked_by_systrim,
    }
}

/// Classe un score CVSS (0.0 à 10.0) en sévérité CVE normalisée.
pub fn classify_cvss_score(score: f32) -> CveSeverity {
    if score >= 9.0 {
        CveSeverity::Critical
    } else if score >= 7.0 {
        CveSeverity::High
    } else if score >= 4.0 {
        CveSeverity::Medium
    } else if score > 0.0 {
        CveSeverity::Low
    } else {
        CveSeverity::None
    }
}

/// Rang de priorité d'une sévérité CVE (0 = plus critique).
pub fn cve_severity_rank(sev: &CveSeverity) -> u8 {
    match sev {
        CveSeverity::Critical => 0,
        CveSeverity::High => 1,
        CveSeverity::Medium => 2,
        CveSeverity::Low => 3,
        CveSeverity::None => 4,
        CveSeverity::Unknown => 5,
    }
}

/// Extrait un terme de recherche produit propre pour interroger NVD (retire numéros de version et parenthèses).
pub fn extract_cve_search_term(name: &str, package_id: &str) -> String {
    let cleaned: String = name
        .split('(')
        .next()
        .unwrap_or(name)
        .split_whitespace()
        .take_while(|tok| {
            !tok.chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        })
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");

    let candidate = cleaned.trim();
    if candidate.len() >= 3 {
        return candidate.to_string();
    }

    package_id
        .split('.')
        .next_back()
        .unwrap_or(package_id)
        .trim()
        .to_string()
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

    #[test]
    fn classifies_exposed_and_local_ports_for_cyber_audit() {
        let smb =
            classify_listening_port("TCP".into(), "0.0.0.0".into(), 445, "System".into(), false);
        assert_eq!(smb.risk_level, PortRiskLevel::CriticalExposed);
        assert!(smb.can_block);

        let local_db = classify_listening_port(
            "TCP".into(),
            "127.0.0.1".into(),
            5432,
            "postgres".into(),
            false,
        );
        assert_eq!(local_db.risk_level, PortRiskLevel::SafeLocal);
        assert!(!local_db.can_block);

        let dev_lan =
            classify_listening_port("TCP".into(), "0.0.0.0".into(), 5173, "node".into(), false);
        assert_eq!(dev_lan.risk_level, PortRiskLevel::WarnExposed);
        assert!(dev_lan.can_block);

        let dns = classify_listening_port("UDP".into(), "0.0.0.0".into(), 53, "dns".into(), false);
        assert!(!dns.can_block);

        let lsass_rpc =
            classify_listening_port("TCP".into(), "0.0.0.0".into(), 49668, "lsass".into(), false);
        assert_eq!(lsass_rpc.risk_level, PortRiskLevel::SafeLocal);
        assert!(!lsass_rpc.can_block);
    }

    #[test]
    fn validates_firewall_protocol_and_rule_names() {
        assert_eq!(normalize_firewall_protocol("tcp"), Some("TCP"));
        assert_eq!(normalize_firewall_protocol(" UDP "), Some("UDP"));
        assert_eq!(normalize_firewall_protocol("TCP; calc.exe"), None);
        assert_eq!(
            systrim_firewall_rule_name("tcp", 445),
            "SysTrim_Block_TCP_445"
        );
    }

    #[test]
    fn classifies_cvss_scores_and_extracts_product_terms() {
        assert_eq!(classify_cvss_score(9.8), CveSeverity::Critical);
        assert_eq!(classify_cvss_score(7.5), CveSeverity::High);
        assert_eq!(classify_cvss_score(5.3), CveSeverity::Medium);
        assert_eq!(classify_cvss_score(2.1), CveSeverity::Low);

        assert_eq!(
            extract_cve_search_term("7-Zip 24.08 (x64)", "7zip.7zip"),
            "7zip"
        );
        assert_eq!(
            extract_cve_search_term("Mozilla Firefox 132.0", "Mozilla.Firefox"),
            "Mozilla Firefox"
        );
    }
}
