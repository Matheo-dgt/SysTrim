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

fn classify_event(
    source: &str,
    event_id: Option<u32>,
    level: &str,
    message: &str,
) -> (Severity, bool, Option<String>) {
    let src_lower = source.to_lowercase();
    let msg_lower = message.to_lowercase();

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

        if (src.contains("disk") && matches!(c.event_id, Some(7 | 11 | 51 | 153)))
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
                    "Vérifiez l'état SMART de votre SSD/HDD.".into(),
                ],
                suggested_rule_id: None,
            });
        } else if src.contains("kernel-power") && c.event_id == Some(41) {
            findings.push(DiagnosticFinding {
                title: "Arrêts brutaux ou redémarrages inattendus (Kernel-Power 41)".into(),
                severity: Severity::Critical,
                category: "Stabilité / Alimentation".into(),
                root_cause: "Le système a redémarré sans arrêt propre (BSOD, coupure d'alimentation ou surchauffe).".into(),
                evidence: format!("Kernel-Power #41 détecté {} fois.", c.count),
                recommended_steps: vec![
                    "Vérifiez la présence de fichiers crash dans C:\\Windows\\Minidump.".into(),
                    "Mettez à jour les pilotes GPU et chipset.".into(),
                ],
                suggested_rule_id: None,
            });
        } else if src.contains("nvlddmkm") || src.contains("amdkmdag") {
            findings.push(DiagnosticFinding {
                title: "Réinitialisations du pilote graphique (GPU TDR)".into(),
                severity: Severity::Warning,
                category: "Pilote GPU".into(),
                root_cause: "Le pilote de la carte graphique a cessé de répondre temporairement."
                    .into(),
                evidence: format!(
                    "{} ({} occurrences) : {}",
                    c.source, c.count, c.sample_message
                ),
                recommended_steps: vec![
                    "Effectuez une réinstallation propre du pilote GPU.".into(),
                    "Surveillez les températures GPU dans le Bilan de santé.".into(),
                ],
                suggested_rule_id: Some("win.perf.gamedvr".into()),
            });
        } else if src.contains("diagnostics-performance") {
            findings.push(DiagnosticFinding {
                title: "Dégradation du temps de démarrage ou de veille détectée".into(),
                severity: Severity::Warning,
                category: "Démarrage / Performance".into(),
                root_cause:
                    "Windows a journalisé une application ou un service qui rallonge le démarrage."
                        .into(),
                evidence: format!(
                    "{} ({} occurrences) : {}",
                    c.source, c.count, c.sample_message
                ),
                recommended_steps: vec![
                    "Passez en revue les programmes au démarrage.".into(),
                    "Appliquez les règles sûres de nettoyage dans SysTrim.".into(),
                ],
                suggested_rule_id: Some("win.bloatware.widgets".into()),
            });
        } else if c.count >= 25 && c.severity == Severity::Warning {
            findings.push(DiagnosticFinding {
                title: format!("Erreur répétitive en boucle : {}", c.source),
                severity: Severity::Warning,
                category: "Service / Processus en boucle".into(),
                root_cause: "Un composant échoue de manière répétée en arrière-plan, consommant CPU et batterie.".into(),
                evidence: format!("{} occurrences entre {} et {}.", c.count, c.first_seen, c.last_seen),
                recommended_steps: vec![
                    "Vérifiez si l'application associée est toujours installée ou à jour.".into(),
                    "Désactivez le service fautif si vous ne l'utilisez plus.".into(),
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
                "Supprimez ces entrées orphelines pour accélérer l'ouverture de session.".into(),
            ],
            suggested_rule_id: None,
        });
    }

    findings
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
