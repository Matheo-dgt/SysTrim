use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Warning,
    Info,
    Noise,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogCluster {
    pub signature: String,
    pub source: String,
    pub event_id: Option<u32>,
    pub level: String,
    pub count: usize,
    pub first_seen: String,
    pub last_seen: String,
    pub sample_message: String,
    pub severity: Severity,
    pub known_noise: bool,
    pub noise_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostEntry {
    pub location: String,
    pub name: String,
    pub missing_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub root_cause: String,
    pub evidence: String,
    pub recommended_steps: Vec<String>,
    pub suggested_rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticDigest {
    pub generated_at: DateTime<Utc>,
    pub os_family: String,
    pub days_analyzed: u32,
    pub raw_event_count: usize,
    pub cluster_count: usize,
    pub ignored_noise_count: usize,
    pub pii_redacted: bool,
    pub clusters: Vec<LogCluster>,
    pub ghost_entries: Vec<GhostEntry>,
    pub heuristic_findings: Vec<DiagnosticFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    Ollama,
    OpenaiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub provider: AiProvider,
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDiagnosisReport {
    pub provider_used: String,
    pub model_used: String,
    pub summary: String,
    pub findings: Vec<DiagnosticFinding>,
    pub raw_response: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RawLogEvent {
    pub source: String,
    pub event_id: Option<u32>,
    pub level: String,
    pub timestamp: String,
    pub message: String,
}

/// Masque les chemins utilisateur, adresses IP et e-mails avant toute analyse externe.
pub fn redact_pii(input: &str) -> String {
    static WIN_USER_RE: OnceLock<Regex> = OnceLock::new();
    static LINUX_USER_RE: OnceLock<Regex> = OnceLock::new();
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    static IPV4_RE: OnceLock<Regex> = OnceLock::new();

    let win_re = WIN_USER_RE.get_or_init(|| {
        Regex::new(r"(?i)([A-Z]:\\Users\\)([^\\/\s]+)").expect("valid win user regex")
    });
    let linux_re = LINUX_USER_RE
        .get_or_init(|| Regex::new(r"(/home/)([^/\s]+)").expect("valid linux user regex"));
    let email_re = EMAIL_RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").expect("valid email regex")
    });
    let ip_re = IPV4_RE
        .get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex"));

    let s = win_re.replace_all(input, "${1}<USER>");
    let s = linux_re.replace_all(&s, "${1}<USER>");
    let s = email_re.replace_all(&s, "<EMAIL>");
    let s = ip_re.replace_all(&s, "<IP>");
    s.into_owned()
}

/// Normalise un message pour regrouper les occurrences répétitives (PID, GUID, timestamps, hex).
fn normalize_signature(source: &str, event_id: Option<u32>, message: &str) -> String {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static NUM_RE: OnceLock<Regex> = OnceLock::new();

    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"0x[0-9a-fA-F]+").expect("hex regex"));
    let num_re = NUM_RE.get_or_init(|| Regex::new(r"\b\d{3,}\b").expect("num regex"));

    let first_line = message.lines().next().unwrap_or("").trim();
    let trimmed: String = first_line.chars().take(120).collect();
    let no_hex = hex_re.replace_all(&trimmed, "<HEX>");
    let normalized = num_re.replace_all(&no_hex, "<N>");

    match event_id {
        Some(id) => format!("{source}#{id}:{normalized}"),
        None => format!("{source}:{normalized}"),
    }
}

/// Identifie les faux positifs connus et évalue la sévérité de base d'un événement.
fn classify_event(
    source: &str,
    event_id: Option<u32>,
    level: &str,
    message: &str,
) -> (Severity, bool, Option<String>) {
    let src_lower = source.to_lowercase();
    let msg_lower = message.to_lowercase();

    // Faux positif Windows ultra-fréquent qui inquiète inutilement les utilisateurs
    if src_lower.contains("distributedcom") && event_id == Some(10016) {
        return (
            Severity::Noise,
            true,
            Some(
                "Événement Windows 10016 bénin et documenté par Microsoft (permissions DCOM)."
                    .into(),
            ),
        );
    }
    if src_lower.contains("metadata staging")
        || (src_lower.contains("device") && event_id == Some(131))
    {
        return (
            Severity::Noise,
            true,
            Some("Bruit réseau bénin lié aux métadonnées d'icônes périphériques Windows.".into()),
        );
    }

    // Problèmes critiques reconnus
    if (src_lower.contains("kernel-power") && event_id == Some(41))
        || src_lower.contains("whea-logger")
        || (src_lower.contains("disk") && matches!(event_id, Some(7 | 11 | 51 | 153)))
        || msg_lower.contains("i/o error")
        || msg_lower.contains("out of memory")
        || msg_lower.contains("oom-killer")
    {
        return (Severity::Critical, false, None);
    }

    if src_lower.contains("nvlddmkm")
        || src_lower.contains("amdkmdag")
        || src_lower.contains("diagnostics-performance")
        || level.eq_ignore_ascii_case("error")
        || level.eq_ignore_ascii_case("critical")
        || level.eq_ignore_ascii_case("err")
    {
        return (Severity::Warning, false, None);
    }

    (Severity::Info, false, None)
}

/// Regroupe, anonymise et produit des constats heuristiques sans même avoir besoin d'IA.
pub fn build_digest(
    os_family: &str,
    days_analyzed: u32,
    raw_events: Vec<RawLogEvent>,
    ghost_entries: Vec<GhostEntry>,
) -> DiagnosticDigest {
    let raw_event_count = raw_events.len();
    let mut map: HashMap<String, LogCluster> = HashMap::new();

    for ev in raw_events {
        let redacted_msg = redact_pii(&ev.message);
        let sig = normalize_signature(&ev.source, ev.event_id, &redacted_msg);
        let (severity, known_noise, noise_reason) =
            classify_event(&ev.source, ev.event_id, &ev.level, &redacted_msg);

        map.entry(sig.clone())
            .and_modify(|cluster| {
                cluster.count += 1;
                if ev.timestamp < cluster.first_seen {
                    cluster.first_seen = ev.timestamp.clone();
                }
                if ev.timestamp > cluster.last_seen {
                    cluster.last_seen = ev.timestamp.clone();
                }
            })
            .or_insert_with(|| {
                let sample: String = redacted_msg.chars().take(280).collect();
                LogCluster {
                    signature: sig,
                    source: ev.source,
                    event_id: ev.event_id,
                    level: ev.level,
                    count: 1,
                    first_seen: ev.timestamp.clone(),
                    last_seen: ev.timestamp,
                    sample_message: sample,
                    severity,
                    known_noise,
                    noise_reason,
                }
            });
    }

    let mut clusters: Vec<LogCluster> = map.into_values().collect();
    clusters.sort_by(|a, b| {
        let rank = |s: &Severity| match s {
            Severity::Critical => 0,
            Severity::Warning => 1,
            Severity::Info => 2,
            Severity::Noise => 3,
        };
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| b.count.cmp(&a.count))
    });

    // Garder au maximum les 40 clusters les plus significatifs pour un contexte propre et rapide
    clusters.truncate(40);

    let ignored_noise_count = clusters
        .iter()
        .filter(|c| c.known_noise)
        .map(|c| c.count)
        .sum();

    let heuristic_findings = build_heuristic_findings(&clusters, &ghost_entries);

    DiagnosticDigest {
        generated_at: Utc::now(),
        os_family: os_family.to_string(),
        days_analyzed,
        raw_event_count,
        cluster_count: clusters.len(),
        ignored_noise_count,
        pii_redacted: true,
        clusters,
        ghost_entries,
        heuristic_findings,
    }
}

fn build_heuristic_findings(
    clusters: &[LogCluster],
    ghosts: &[GhostEntry],
) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    for c in clusters {
        if c.known_noise {
            continue;
        }
        let src = c.source.to_lowercase();
        let msg = c.sample_message.to_lowercase();

        if src.contains("disk") && matches!(c.event_id, Some(7 | 11 | 51 | 153))
            || msg.contains("i/o error")
        {
            findings.push(DiagnosticFinding {
                title: "Erreurs disque / stockage détectées (risque matériel)".into(),
                severity: Severity::Critical,
                category: "Stockage / Matériel".into(),
                root_cause: "Des erreurs de lecture/écriture ou des délais contrôleur disque apparaissent dans les journaux système.".into(),
                evidence: format!("{} ({} occurrences) : {}", c.source, c.count, c.sample_message),
                recommended_steps: vec![
                    "Sauvegardez immédiatement vos fichiers importants.".into(),
                    "Vérifiez l'état SMART de votre SSD/HDD (CrystalDiskInfo sur Windows, smartctl sur Linux).".into(),
                    "Vérifiez le câble SATA ou la mise à jour du firmware NVMe.".into(),
                ],
                suggested_rule_id: None,
            });
        } else if src.contains("kernel-power") && c.event_id == Some(41) {
            findings.push(DiagnosticFinding {
                title: "Arrêts brutaux ou redémarrages inattendus (Kernel-Power 41)".into(),
                severity: Severity::Critical,
                category: "Stabilité / Alimentation".into(),
                root_cause: "Le système a redémarré sans arrêt propre (BSOD, coupure d'alimentation, veille rapide défectueuse ou surchauffe).".into(),
                evidence: format!("Kernel-Power #41 détecté {} fois.", c.count),
                recommended_steps: vec![
                    "Vérifiez la présence de fichiers crash dans C:\\Windows\\Minidump.".into(),
                    "Mettez à jour les pilotes GPU et chipset, puis testez la désactivation du Démarrage rapide Windows.".into(),
                ],
                suggested_rule_id: None,
            });
        } else if src.contains("nvlddmkm") || src.contains("amdkmdag") {
            findings.push(DiagnosticFinding {
                title: "Réinitialisations du pilote graphique (GPU TDR)".into(),
                severity: Severity::Warning,
                category: "Pilote GPU".into(),
                root_cause: "Le pilote de la carte graphique a cessé de répondre temporairement et a été réinitialisé par le noyau.".into(),
                evidence: format!("{} ({} occurrences) : {}", c.source, c.count, c.sample_message),
                recommended_steps: vec![
                    "Effectuez une réinstallation propre du pilote GPU (ou revenez à une version stable).".into(),
                    "Surveillez les températures GPU en charge et désactivez l'overclocking si actif.".into(),
                ],
                suggested_rule_id: Some("win.perf.gamedvr".into()),
            });
        } else if src.contains("diagnostics-performance") {
            findings.push(DiagnosticFinding {
                title: "Dégradation du temps de démarrage ou de veille détectée".into(),
                severity: Severity::Warning,
                category: "Démarrage / Performance".into(),
                root_cause: "Windows a journalisé une application ou un service qui rallonge significativement le boot.".into(),
                evidence: format!("{} ({} occurrences) : {}", c.source, c.count, c.sample_message),
                recommended_steps: vec![
                    "Passez en revue les programmes au démarrage dans le Gestionnaire des tâches.".into(),
                    "Appliquez les règles sûres de nettoyage dans l'onglet Règles de SysTrim.".into(),
                ],
                suggested_rule_id: Some("win.bloatware.widgets".into()),
            });
        } else if c.count >= 25 && c.severity == Severity::Warning {
            findings.push(DiagnosticFinding {
                title: format!("Erreur répétitive en boucle : {}", c.source),
                severity: Severity::Warning,
                category: "Service / Processus en boucle".into(),
                root_cause: "Un composant système ou applicatif échoue de manière répétée en arrière-plan, consommant CPU et batterie.".into(),
                evidence: format!("{} occurrences entre {} et {}.", c.count, c.first_seen, c.last_seen),
                recommended_steps: vec![
                    "Vérifiez si l'application associée est toujours installée ou à jour.".into(),
                    "Désactivez le service ou la tâche planifiée fautive si vous ne l'utilisez plus.".into(),
                ],
                suggested_rule_id: None,
            });
        }
    }

    if !ghosts.is_empty() {
        findings.push(DiagnosticFinding {
            title: format!("{} entrée(s) de démarrage « fantôme(s) » détectée(s)", ghosts.len()),
            severity: Severity::Warning,
            category: "Fichiers & Démarrage".into(),
            root_cause: "Des programmes désinstallés ont laissé des entrées au démarrage qui pointent vers des fichiers introuvables.".into(),
            evidence: ghosts
                .iter()
                .take(3)
                .map(|g| format!("{} -> {}", g.name, redact_pii(&g.missing_target)))
                .collect::<Vec<_>>()
                .join(" | "),
            recommended_steps: vec![
                "Supprimez ces entrées orphelines pour éliminer les erreurs silencieuses à l'ouverture de session.".into(),
            ],
            suggested_rule_id: None,
        });
    }

    findings
}

/// Collecte les logs système réels sur la machine courante (Windows ou Linux).
pub fn collect_system_diagnostics(days: u32) -> Result<DiagnosticDigest, String> {
    let clamped_days = days.clamp(1, 90);

    #[cfg(target_os = "windows")]
    {
        let events = collect_windows_events(clamped_days)?;
        let ghosts = detect_windows_ghost_startups();
        Ok(build_digest("windows", clamped_days, events, ghosts))
    }

    #[cfg(target_os = "linux")]
    {
        let events = collect_linux_events(clamped_days)?;
        let ghosts = detect_linux_ghost_autostarts();
        Ok(build_digest("linux", clamped_days, events, ghosts))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Ok(build_digest("unsupported", clamped_days, vec![], vec![]))
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_events(days: u32) -> Result<Vec<RawLogEvent>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let script = format!(
        r#"$start = (Get-Date).AddDays(-{days})
$events = @()
foreach ($log in @('System', 'Application', 'Microsoft-Windows-Diagnostics-Performance/Operational')) {{
    try {{
        $batch = Get-WinEvent -FilterHashtable @{{ LogName=$log; Level=1,2,3; StartTime=$start }} -MaxEvents 400 -ErrorAction SilentlyContinue
        if ($batch) {{
            foreach ($e in $batch) {{
                $events += [PSCustomObject]@{{
                    source = $e.ProviderName
                    event_id = $e.Id
                    level = $e.LevelDisplayName
                    timestamp = $e.TimeCreated.ToString('o')
                    message = if ($e.Message) {{ $e.Message.Substring(0, [Math]::Min(320, $e.Message.Length)) }} else {{ '' }}
                }}
            }}
        }}
    }} catch {{}}
}}
if ($events.Count -eq 0) {{ '[]' }} else {{ $events | ConvertTo-Json -Compress }}"#
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Échec d'exécution PowerShell : {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "[]" {
        return Ok(Vec::new());
    }

    #[derive(Deserialize)]
    struct PsEvent {
        source: Option<String>,
        event_id: Option<u32>,
        level: Option<String>,
        timestamp: Option<String>,
        message: Option<String>,
    }

    // PowerShell ConvertTo-Json renvoie un objet seul s'il n'y a qu'1 élément
    let parsed: Vec<PsEvent> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<PsEvent>(&stdout)
            .map(|single| vec![single])
            .unwrap_or_default()
    };

    Ok(parsed
        .into_iter()
        .map(|p| RawLogEvent {
            source: p.source.unwrap_or_else(|| "Windows".into()),
            event_id: p.event_id,
            level: p.level.unwrap_or_else(|| "Warning".into()),
            timestamp: p.timestamp.unwrap_or_else(|| Utc::now().to_rfc3339()),
            message: p.message.unwrap_or_default(),
        })
        .collect())
}

#[cfg(target_os = "windows")]
fn detect_windows_ghost_startups() -> Vec<GhostEntry> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let script = r#"$ghosts = @()
$keys = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')
foreach ($k in $keys) {
    if (Test-Path $k) {
        $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
        foreach ($p in $props) {
            $cmd = [string]$p.Value
            $exe = if ($cmd -match '^"([^"]+)"') { $Matches[1] } else { ($cmd -split '\s+')[0] }
            $expanded = [Environment]::ExpandEnvironmentVariables($exe)
            if ($expanded -match '^[A-Za-z]:\\' -and -not (Test-Path $expanded)) {
                $ghosts += [PSCustomObject]@{ location=$k; name=$p.Name; missing_target=$expanded }
            }
        }
    }
}
if ($ghosts.Count -eq 0) { '[]' } else { $ghosts | ConvertTo-Json -Compress }"#;

    let Ok(output) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "[]" {
        return Vec::new();
    }

    if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<GhostEntry>(&stdout)
            .map(|single| vec![single])
            .unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_events(days: u32) -> Result<Vec<RawLogEvent>, String> {
    use std::process::Command;

    let since = format!("-{days} days");
    let output = Command::new("journalctl")
        .args([
            "--since",
            &since,
            "-p",
            "warning..emerg",
            "-n",
            "800",
            "--output=json",
            "--no-pager",
        ])
        .output()
        .map_err(|e| format!("Échec journalctl : {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut events = Vec::new();

    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let source = val
            .get("_SYSTEMD_UNIT")
            .or_else(|| val.get("SYSLOG_IDENTIFIER"))
            .and_then(|v| v.as_str())
            .unwrap_or("kernel")
            .to_string();
        let message = val
            .get("MESSAGE")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let priority = val.get("PRIORITY").and_then(|v| v.as_str()).unwrap_or("4");
        let level = match priority {
            "0" | "1" | "2" => "Critical",
            "3" => "Error",
            _ => "Warning",
        }
        .to_string();
        let timestamp = val
            .get("__REALTIME_TIMESTAMP")
            .and_then(|v| v.as_str())
            .and_then(|us| us.parse::<i64>().ok())
            .and_then(|us| DateTime::from_timestamp_micros(us))
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        events.push(RawLogEvent {
            source,
            event_id: None,
            level,
            timestamp,
            message,
        });
    }

    Ok(events)
}

#[cfg(target_os = "linux")]
fn detect_linux_ghost_autostarts() -> Vec<GhostEntry> {
    use std::fs;
    use std::path::Path;

    let mut ghosts = Vec::new();
    let Some(config_dir) = dirs::config_dir() else {
        return ghosts;
    };
    let autostart = config_dir.join("autostart");
    let Ok(entries) = fs::read_dir(&autostart) else {
        return ghosts;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            if let Some(exec_val) = line.strip_prefix("Exec=") {
                let bin = exec_val
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches('"');
                if bin.starts_with('/') && !Path::new(bin).exists() {
                    ghosts.push(GhostEntry {
                        location: "~/.config/autostart".into(),
                        name: path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("entry")
                            .to_string(),
                        missing_target: bin.to_string(),
                    });
                }
            }
        }
    }

    ghosts
}

/// Envoie uniquement le résumé anonymisé à Ollama (local) ou à une API compatible OpenAI.
pub async fn analyze_with_ai(
    digest: DiagnosticDigest,
    config: AiConfig,
) -> Result<AiDiagnosisReport, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .build()
        .map_err(|e| format!("Impossible d'initialiser le client HTTP : {e}"))?;

    // Ne transmettre que les clusters utiles (hors bruit connu)
    let compact_clusters: Vec<&LogCluster> = digest
        .clusters
        .iter()
        .filter(|c| !c.known_noise)
        .take(20)
        .collect();

    let payload_json = serde_json::json!({
        "os": digest.os_family,
        "days_analyzed": digest.days_analyzed,
        "raw_event_count": digest.raw_event_count,
        "ghost_entries": digest.ghost_entries,
        "clusters": compact_clusters,
    });

    let system_prompt = r#"Tu es un ingénieur système senior Windows et Linux.
Analyse ce résumé ANONYMISÉ de logs système et d'entrées de démarrage fantômes.
RÈGLES STRICTES :
1. Ignore le bruit système normal, concentre-toi sur les vrais problèmes de stabilité, performance, pilotes ou matériel.
2. Ne propose JAMAIS de commande destructive aveugle. Donne des étapes claires, réversibles et sûres.
3. Réponds UNIQUEMENT en JSON valide respectant exactement ce schéma :
{
  "summary": "Résumé global en 2 phrases en français",
  "findings": [
    {
      "title": "Titre court du problème",
      "severity": "critical" | "warning" | "info",
      "category": "Pilote | Stockage | Service | Performance | Démarrage",
      "root_cause": "Explication claire de la cause probable",
      "evidence": "Preuve issue des logs fournis",
      "recommended_steps": ["Étape 1", "Étape 2"],
      "suggested_rule_id": null
    }
  ]
}"#;

    let user_prompt = format!("Voici le résumé anonymisé :\n{payload_json}");

    let raw_text = match config.provider {
        AiProvider::Ollama => {
            let url = format!("{}/api/chat", config.endpoint.trim_end_matches('/'));
            let body = serde_json::json!({
                "model": config.model,
                "stream": false,
                "format": "json",
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });

            let resp = client.post(&url).json(&body).send().await.map_err(|e| {
                format!("Impossible de joindre Ollama sur {url} (Ollama est-il lancé ?) : {e}")
            })?;

            if !resp.status().is_success() {
                return Err(format!(
                    "Ollama a répondu avec le statut HTTP {}",
                    resp.status()
                ));
            }

            let val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Réponse Ollama invalide : {e}"))?;
            val["message"]["content"].as_str().unwrap_or("").to_string()
        }
        AiProvider::OpenaiCompatible => {
            let url = format!("{}/chat/completions", config.endpoint.trim_end_matches('/'));
            let body = serde_json::json!({
                "model": config.model,
                "temperature": 0.2,
                "response_format": { "type": "json_object" },
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });

            let mut req = client.post(&url).json(&body);
            if let Some(key) = &config.api_key {
                if !key.trim().is_empty() {
                    req = req.bearer_auth(key.trim());
                }
            }

            let resp = req
                .send()
                .await
                .map_err(|e| format!("Impossible de joindre l'API IA ({url}) : {e}"))?;

            if !resp.status().is_success() {
                return Err(format!(
                    "L'API IA a répondu avec le statut HTTP {}",
                    resp.status()
                ));
            }

            let val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Réponse JSON API invalide : {e}"))?;
            val["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string()
        }
    };

    #[derive(Deserialize)]
    struct ParsedAiOutput {
        summary: String,
        findings: Vec<DiagnosticFinding>,
    }

    let provider_label = match config.provider {
        AiProvider::Ollama => "Ollama (Local)".to_string(),
        AiProvider::OpenaiCompatible => "API OpenAI-compatible".to_string(),
    };

    if let Ok(parsed) = serde_json::from_str::<ParsedAiOutput>(&raw_text) {
        Ok(AiDiagnosisReport {
            provider_used: provider_label,
            model_used: config.model,
            summary: parsed.summary,
            findings: parsed.findings,
            raw_response: None,
        })
    } else {
        Ok(AiDiagnosisReport {
            provider_used: provider_label,
            model_used: config.model,
            summary: "L'IA a répondu en texte libre (voir le détail ci-dessous).".into(),
            findings: Vec::new(),
            raw_response: Some(raw_text),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_windows_linux_paths_emails_and_ips() {
        let raw = r"Error for user C:\Users\mathe\AppData\file.exe from 192.168.1.42 (/home/alice/app) contact bob@example.com";
        let clean = redact_pii(raw);
        assert!(!clean.contains("mathe"));
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("192.168.1.42"));
        assert!(!clean.contains("bob@example.com"));
        assert!(clean.contains(r"C:\Users\<USER>\AppData\file.exe"));
        assert!(clean.contains("/home/<USER>/app"));
    }

    #[test]
    fn clusters_repeated_events_and_flags_known_noise() {
        let events = vec![
            RawLogEvent {
                source: "Microsoft-Windows-DistributedCOM".into(),
                event_id: Some(10016),
                level: "Warning".into(),
                timestamp: "2026-12-10T10:00:00Z".into(),
                message: "Permission DCOM 0x80070005".into(),
            },
            RawLogEvent {
                source: "Microsoft-Windows-DistributedCOM".into(),
                event_id: Some(10016),
                level: "Warning".into(),
                timestamp: "2026-12-11T10:00:00Z".into(),
                message: "Permission DCOM 0x80070005".into(),
            },
            RawLogEvent {
                source: "disk".into(),
                event_id: Some(153),
                level: "Warning".into(),
                timestamp: "2026-12-12T10:00:00Z".into(),
                message: "The IO operation at logical block address 0x1234 for Disk 0 was retried."
                    .into(),
            },
        ];

        let digest = build_digest("windows", 30, events, vec![]);
        assert_eq!(digest.raw_event_count, 3);
        assert_eq!(digest.cluster_count, 2);
        assert_eq!(digest.ignored_noise_count, 2);
        assert_eq!(digest.clusters[0].severity, Severity::Critical);
        assert_eq!(digest.heuristic_findings.len(), 1);
    }
}
