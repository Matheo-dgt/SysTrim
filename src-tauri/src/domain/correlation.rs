use crate::domain::diagnostics::{DiagnosticDigest, Severity};
use crate::domain::disk::{DiskCategory, DiskScanReport};
use crate::domain::health::{HealthReport, ThermalStatus};
use crate::domain::security::{CheckStatus, SecurityAuditReport};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationModule {
    Health,
    Security,
    Diagnostics,
    Disk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSignal {
    pub module: CorrelationModule,
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    pub root_cause: String,
    pub signals: Vec<ModuleSignal>,
    pub recommended_actions: Vec<String>,
    pub target_tab: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSnapshotSummary {
    pub health_score: u8,
    pub security_score: u8,
    pub critical_log_clusters: usize,
    pub reclaimable_mb: u64,
    pub old_drivers_count: usize,
    pub outdated_packages_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedCorrelationReport {
    pub generated_at: DateTime<Utc>,
    pub unified_score: u8,
    pub overall_verdict: String,
    pub modules_summary: ModuleSnapshotSummary,
    pub incidents: Vec<CorrelatedIncident>,
}

/// Bundle complet renvoyé par le diagnostic unifié afin de pré-remplir
/// instantanément les 4 onglets (Santé, Sécurité, Diagnostic IA, Disque).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedCorrelationBundle {
    pub report: UnifiedCorrelationReport,
    pub health: HealthReport,
    pub security: SecurityAuditReport,
    pub diagnostics: DiagnosticDigest,
    pub disk: DiskScanReport,
}

fn bytes_to_mb(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

/// Moteur pur de corrélation multi-modules (Santé × Sécurité/Pilotes × Logs × Disque).
pub fn correlate_modules(
    health: &HealthReport,
    security: &SecurityAuditReport,
    diagnostics: &DiagnosticDigest,
    disk: &DiskScanReport,
) -> UnifiedCorrelationReport {
    let mut incidents: Vec<CorrelatedIncident> = Vec::new();

    let non_noise_clusters: Vec<_> = diagnostics
        .clusters
        .iter()
        .filter(|c| !c.known_noise)
        .collect();
    let critical_log_clusters = non_noise_clusters
        .iter()
        .filter(|c| c.severity == Severity::Critical)
        .count();
    let old_drivers_count = security.drivers.iter().filter(|d| d.is_old).count();
    let reclaimable_mb = bytes_to_mb(disk.total_reclaimable_bytes);

    // 1. Corrélation GPU / Graphique
    {
        let mut signals = Vec::new();
        let old_gpu_driver = security.drivers.iter().find(|d| {
            d.is_old
                && (d.device_class.to_lowercase().contains("display")
                    || d.device_name.to_lowercase().contains("nvidia")
                    || d.device_name.to_lowercase().contains("radeon")
                    || d.device_name.to_lowercase().contains("amd")
                    || d.device_name.to_lowercase().contains("intel")
                        && d.device_name.to_lowercase().contains("graphics"))
        });
        if let Some(drv) = old_gpu_driver {
            let age = drv
                .age_months
                .map(|m| format!("{m} mois"))
                .unwrap_or_else(|| "ancien".into());
            signals.push(ModuleSignal {
                module: CorrelationModule::Security,
                label: "Pilote graphique obsolète".into(),
                value: format!("{} ({})", drv.device_name, age),
            });
        }

        let gpu_log_hits: usize = non_noise_clusters
            .iter()
            .filter(|c| {
                let s = format!("{} {}", c.source, c.sample_message).to_lowercase();
                s.contains("nvlddmkm")
                    || s.contains("amdkmdag")
                    || s.contains("igdkmd")
                    || s.contains("dxgkrnl")
                    || s.contains("display")
                    || s.contains("gpu")
            })
            .map(|c| c.count)
            .sum();
        if gpu_log_hits > 0 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Diagnostics,
                label: "Erreurs graphiques dans les logs".into(),
                value: format!("{gpu_log_hits} événement(s) détecté(s)"),
            });
        }

        if let Some(gpu) = &health.gpu {
            if let Some(temp) = gpu.temperature_c {
                if temp >= 75.0 {
                    signals.push(ModuleSignal {
                        module: CorrelationModule::Health,
                        label: "Température GPU élevée".into(),
                        value: format!("{temp:.0} °C sur {}", gpu.name),
                    });
                }
            }
        }

        let gpu_shader_mb: u64 = bytes_to_mb(
            disk.targets
                .iter()
                .filter(|t| t.category == DiskCategory::GpuShader)
                .map(|t| t.size_bytes)
                .sum(),
        );
        if gpu_shader_mb >= 150 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Disk,
                label: "Cache shaders volumineux".into(),
                value: format!("{gpu_shader_mb} Mo accumulés"),
            });
        }

        if signals.len() >= 2 {
            let is_critical = gpu_log_hits >= 2
                || health
                    .gpu
                    .as_ref()
                    .and_then(|g| g.temperature_c)
                    .map(|t| t >= 85.0)
                    .unwrap_or(false);
            incidents.push(CorrelatedIncident {
                id: "corr-gpu-stack".into(),
                title: "Instabilité ou surcharge de la pile graphique (GPU)".into(),
                severity: if is_critical {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                summary: format!(
                    "{} signaux convergents détectés autour de votre carte graphique.",
                    signals.len()
                ),
                root_cause: "Un pilote graphique daté combiné à des erreurs vidéo, une chauffe ou un cache de shaders corrompu provoque des micro-freezes, écrans noirs ou chutes de FPS.".into(),
                signals,
                recommended_actions: vec![
                    "Mettre à jour le pilote graphique depuis l'onglet Sécurité & Pilotes.".into(),
                    "Purger le cache de shaders GPU depuis le Scanner disque pour forcer une recompilation propre.".into(),
                    "Vérifier la courbe de ventilation et la température GPU en charge dans Bilan de santé.".into(),
                ],
                target_tab: "security".into(),
            });
        }
    }

    // 2. Corrélation Stockage & Intégrité disque
    {
        let mut signals = Vec::new();
        let tight_disk = health
            .disks
            .iter()
            .find(|d| d.free_percent < 15 || !d.smart_status.to_lowercase().contains("ok"));
        if let Some(d) = tight_disk {
            signals.push(ModuleSignal {
                module: CorrelationModule::Health,
                label: "Disque sous pression".into(),
                value: format!(
                    "{} ({} % libre, SMART : {})",
                    d.mount_point, d.free_percent, d.smart_status
                ),
            });
        }

        let disk_log_hits: usize = non_noise_clusters
            .iter()
            .filter(|c| {
                let s = format!("{} {}", c.source, c.sample_message).to_lowercase();
                s.contains("ntfs")
                    || s.contains("disk")
                    || s.contains("nvme")
                    || s.contains("storahci")
                    || s.contains("ext4")
                    || s.contains("i/o error")
            })
            .map(|c| c.count)
            .sum();
        if disk_log_hits > 0 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Diagnostics,
                label: "Erreurs disque / système de fichiers".into(),
                value: format!("{disk_log_hits} événement(s) I/O"),
            });
        }

        if reclaimable_mb >= 500 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Disk,
                label: "Caches récupérables".into(),
                value: format!("{reclaimable_mb} Mo libérables immédiatement"),
            });
        }

        if signals.len() >= 2 {
            let is_critical = disk_log_hits > 0
                || health
                    .disks
                    .iter()
                    .any(|d| d.free_percent < 8 || d.smart_status.to_lowercase().contains("fail"));
            incidents.push(CorrelatedIncident {
                id: "corr-storage-health".into(),
                title: "Saturation ou fragilité du sous-système de stockage".into(),
                severity: if is_critical {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                summary: "L'espace disque réduit, les caches accumulés et/ou les erreurs I/O menacent la réactivité du système.".into(),
                root_cause: "Un SSD presque plein perd en performances d'écriture (wear leveling dégradé) et empêche Windows/Linux de gérer correctement le swap et les mises à jour.".into(),
                signals,
                recommended_actions: vec![
                    format!("Libérer jusqu'à {reclaimable_mb} Mo via l'onglet Scanner disque."),
                    "Conserver au moins 15 % d'espace libre sur la partition système.".into(),
                    "Si des erreurs I/O sont présentes, sauvegarder vos données et lancer `chkdsk` (Windows) ou `smartctl -a` (Linux).".into(),
                ],
                target_tab: "disk".into(),
            });
        }
    }

    // 3. Corrélation Thermique & Stabilité noyau
    {
        let mut signals = Vec::new();
        let hot_sensor = health
            .sensors
            .iter()
            .find(|s| s.status == ThermalStatus::Hot || s.temperature_c >= 80.0);
        if let Some(sensor) = hot_sensor {
            signals.push(ModuleSignal {
                module: CorrelationModule::Health,
                label: "Point chaud détecté".into(),
                value: format!("{} à {:.0} °C", sensor.label, sensor.temperature_c),
            });
        } else if let Some(cpu_t) = health.cpu_temp_c {
            if cpu_t >= 78.0 {
                signals.push(ModuleSignal {
                    module: CorrelationModule::Health,
                    label: "CPU chaud".into(),
                    value: format!("{cpu_t:.0} °C ({:.0} % charge)", health.cpu_usage_percent),
                });
            }
        }

        let kernel_hits: usize = non_noise_clusters
            .iter()
            .filter(|c| {
                let s = format!("{} {}", c.source, c.sample_message).to_lowercase();
                s.contains("kernel-power")
                    || s.contains("whea")
                    || s.contains("thermal")
                    || s.contains("bugcheck")
                    || s.contains("throttl")
            })
            .map(|c| c.count)
            .sum();
        if kernel_hits > 0 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Diagnostics,
                label: "Incidents noyau / alimentation".into(),
                value: format!("{kernel_hits} arrêt(s) ou alerte(s) noyau"),
            });
        }

        if old_drivers_count >= 2 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Security,
                label: "Pilotes matériels anciens".into(),
                value: format!("{old_drivers_count} pilote(s) > 18 mois"),
            });
        }

        if signals.len() >= 2 && (hot_sensor.is_some() || kernel_hits > 0) {
            incidents.push(CorrelatedIncident {
                id: "corr-thermal-stability".into(),
                title: "Risque de throttling thermique ou d'instabilité noyau".into(),
                severity: if kernel_hits > 0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                summary: "Des températures élevées coïncident avec des erreurs noyau ou des pilotes datés.".into(),
                root_cause: "Une surchauffe prolongée combinée à des pilotes chipset/gestion d'énergie anciens peut déclencher des redémarrages brutaux (Kernel-Power 41) ou brider la fréquence CPU.".into(),
                signals,
                recommended_actions: vec![
                    "Surveiller l'historique thermique CPU/GPU en cliquant sur les cartes dans Bilan de santé.".into(),
                    "Mettre à jour tous les pilotes anciens depuis Sécurité & Pilotes.".into(),
                    "Nettoyer les ventilateurs / grilles d'aération si la température dépasse 85 °C en charge normale.".into(),
                ],
                target_tab: "health".into(),
            });
        }
    }

    // 4. Corrélation Surface de sécurité & Maintenance
    {
        let mut signals = Vec::new();
        let failed_checks = security
            .hygiene_checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail || c.status == CheckStatus::Warn)
            .count();
        if failed_checks > 0 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Security,
                label: "Hygiène OS à renforcer".into(),
                value: format!("{failed_checks} contrôle(s) en alerte"),
            });
        }
        if security.outdated_packages.len() >= 3 {
            signals.push(ModuleSignal {
                module: CorrelationModule::Security,
                label: "Logiciels obsolètes".into(),
                value: format!(
                    "{} mise(s) à jour en attente",
                    security.outdated_packages.len()
                ),
            });
        }
        if !diagnostics.ghost_entries.is_empty() {
            signals.push(ModuleSignal {
                module: CorrelationModule::Diagnostics,
                label: "Résidus au démarrage".into(),
                value: format!("{} entrée(s) fantôme(s)", diagnostics.ghost_entries.len()),
            });
        }

        if signals.len() >= 2 {
            incidents.push(CorrelatedIncident {
                id: "corr-security-hygiene".into(),
                title: "Dette de maintenance logicielle et sécurité".into(),
                severity: if failed_checks > 0 && security.outdated_packages.len() >= 5 {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                summary: "Plusieurs logiciels obsolètes, alertes de sécurité ou résidus de démarrage s'accumulent.".into(),
                root_cause: "Les logiciels non mis à jour et les entrées résiduelles augmentent la surface d'attaque et ralentissent l'ouverture de session.".into(),
                signals,
                recommended_actions: vec![
                    "Mettre à jour ou désinstaller les logiciels obsolètes inutilisés dans Sécurité & Pilotes.".into(),
                    "Passer en revue les contrôles de sécurité en alerte (pare-feu, chiffrement, mises à jour).".into(),
                    "Vérifier les programmes au démarrage dans Performance & Démarrage.".into(),
                ],
                target_tab: "security".into(),
            });
        }
    }

    // Tri par gravité décroissante
    incidents.sort_by_key(|i| match i.severity {
        Severity::Critical => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
        Severity::Noise => 3,
    });

    // Score unifié pondéré
    let mut score: i32 =
        ((health.health_score as i32 * 45) + (security.security_score as i32 * 45)) / 100 + 10;
    for inc in &incidents {
        match inc.severity {
            Severity::Critical => score -= 14,
            Severity::Warning => score -= 7,
            Severity::Info => score -= 2,
            Severity::Noise => {}
        }
    }
    let unified_score = score.clamp(10, 100) as u8;

    let overall_verdict = if incidents.is_empty() {
        "Aucune corrélation négative détectée : vos 4 modules (Santé, Sécurité, Logs, Disque) sont cohérents et sains.".into()
    } else if incidents.iter().any(|i| i.severity == Severity::Critical) {
        format!(
            "{} corrélation(s) multi-modules détectée(s), dont au moins une critique à traiter en priorité.",
            incidents.len()
        )
    } else {
        format!(
            "{} piste(s) d'optimisation croisée(s) identifiée(s) entre vos modules système.",
            incidents.len()
        )
    };

    UnifiedCorrelationReport {
        generated_at: Utc::now(),
        unified_score,
        overall_verdict,
        modules_summary: ModuleSnapshotSummary {
            health_score: health.health_score,
            security_score: security.security_score,
            critical_log_clusters,
            reclaimable_mb,
            old_drivers_count,
            outdated_packages_count: security.outdated_packages.len(),
        },
        incidents,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::diagnostics::LogCluster;
    use crate::domain::disk::DiskTarget;
    use crate::domain::health::{BatteryHealth, GpuTelemetry};
    use crate::domain::security::DriverInfo;

    #[test]
    fn correlates_gpu_driver_logs_thermals_and_shader_cache() {
        let health = HealthReport {
            generated_at: Utc::now(),
            os_family: "windows".into(),
            health_score: 74,
            cpu_brand: "Test CPU".into(),
            cpu_temp_c: Some(55.0),
            cpu_usage_percent: 20.0,
            ram_used_gb: 8.0,
            ram_total_gb: 16.0,
            uptime_hours: 5,
            sensors: vec![],
            gpu: Some(GpuTelemetry {
                name: "NVIDIA RTX 4070".into(),
                temperature_c: Some(86.0),
                utilization_percent: Some(60),
                vram_used_mb: Some(4096),
                vram_total_mb: Some(12288),
                fan_percent: Some(75),
            }),
            disks: vec![],
            battery: BatteryHealth {
                present: false,
                charge_percent: None,
                status: "Secteur".into(),
                wear_percent: None,
            },
            sensor_note: None,
        };

        let security = SecurityAuditReport {
            generated_at: Utc::now(),
            os_family: "windows".into(),
            security_score: 82,
            hygiene_checks: vec![],
            outdated_packages: vec![],
            drivers: vec![DriverInfo {
                device_name: "NVIDIA GeForce RTX 4070".into(),
                provider: "NVIDIA".into(),
                device_class: "Display".into(),
                version: "31.0.15.3623".into(),
                driver_date: "2023-06-14".into(),
                age_months: Some(24),
                is_old: true,
                note: None,
            }],
            listening_ports: vec![],
        };

        let diagnostics = DiagnosticDigest {
            generated_at: Utc::now(),
            os_family: "windows".into(),
            days_analyzed: 30,
            raw_event_count: 10,
            cluster_count: 1,
            ignored_noise_count: 0,
            pii_redacted: true,
            clusters: vec![LogCluster {
                signature: "nvlddmkm::14".into(),
                source: "nvlddmkm".into(),
                event_id: Some(14),
                level: "Error".into(),
                count: 4,
                first_seen: "2026-12-01".into(),
                last_seen: "2026-12-15".into(),
                sample_message: "GPU driver reset detected".into(),
                severity: Severity::Critical,
                known_noise: false,
                noise_reason: None,
            }],
            ghost_entries: vec![],
            heuristic_findings: vec![],
        };

        let disk = DiskScanReport {
            generated_at: Utc::now(),
            scan_duration_ms: 120,
            total_reclaimable_bytes: 910 * 1024 * 1024,
            targets: vec![DiskTarget {
                id: "nv-cache".into(),
                name: "Cache Shaders NVIDIA".into(),
                category: DiskCategory::GpuShader,
                path: r"C:\Users\demo\AppData\Local\NVIDIA\DXCache".into(),
                size_bytes: 910 * 1024 * 1024,
                file_count: 340,
                safe_to_clean: true,
                description: "Shaders DirectX".into(),
            }],
        };

        let report = correlate_modules(&health, &security, &diagnostics, &disk);
        let gpu_inc = report
            .incidents
            .iter()
            .find(|i| i.id == "corr-gpu-stack")
            .expect("GPU correlation incident should be triggered");
        assert_eq!(gpu_inc.severity, Severity::Critical);
        assert_eq!(gpu_inc.signals.len(), 4);
    }
}
