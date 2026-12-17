use crate::domain::diagnostics::AiConfig;
use crate::domain::security::{
    classify_cvss_score, cve_severity_rank, extract_cve_search_term, CveEntry, CveSeverity,
    OutdatedPackage, PackageVulnerabilityReport,
};
use crate::infrastructure::ai::http_ai_advisor::request_json_completion;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

static NVD_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn nvd_http_client() -> Option<&'static reqwest::Client> {
    if let Some(c) = NVD_CLIENT.get() {
        return Some(c);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .connect_timeout(std::time::Duration::from_secs(3))
        .user_agent("SysTrim/0.1 (Security Audit)")
        .build()
        .ok()?;
    let _ = NVD_CLIENT.set(client);
    NVD_CLIENT.get()
}

enum NvdLookupOutcome {
    Found(Vec<CveEntry>),
    RateLimitedOrOffline,
}

/// Interroge la base publique NIST NVD v2.0 pour récupérer de vraies CVE vérifiées (sans clé API).
/// Inclut un disjoncteur (circuit-breaker) sur 403/429 ou erreur réseau pour ne jamais ralentir l'application.
async fn query_nvd_cves(search_term: &str) -> NvdLookupOutcome {
    let trimmed = search_term.trim();
    if trimmed.len() < 3 {
        return NvdLookupOutcome::Found(Vec::new());
    }
    let Some(client) = nvd_http_client() else {
        return NvdLookupOutcome::RateLimitedOrOffline;
    };

    let resp = match client
        .get("https://services.nvd.nist.gov/rest/json/cves/2.0")
        .query(&[
            ("keywordSearch", trimmed),
            ("resultsPerPage", "3"),
            ("noRejected", ""),
        ])
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) if r.status().as_u16() == 403 || r.status().as_u16() == 429 => {
            return NvdLookupOutcome::RateLimitedOrOffline;
        }
        Ok(_) => return NvdLookupOutcome::Found(Vec::new()),
        Err(_) => return NvdLookupOutcome::RateLimitedOrOffline,
    };

    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return NvdLookupOutcome::Found(Vec::new());
    };

    let Some(vulns) = val["vulnerabilities"].as_array() else {
        return NvdLookupOutcome::Found(Vec::new());
    };

    let mut entries = Vec::new();
    for item in vulns {
        let cve = &item["cve"];
        let Some(id) = cve["id"].as_str() else {
            continue;
        };
        let description = cve["descriptions"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|d| d["lang"].as_str() == Some("fr"))
                    .or_else(|| arr.iter().find(|d| d["lang"].as_str() == Some("en")))
                    .and_then(|d| d["value"].as_str())
            })
            .unwrap_or("Vulnérabilité référencée dans la base NIST NVD.")
            .chars()
            .take(220)
            .collect::<String>();

        let score = cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"]
            .as_f64()
            .or_else(|| cve["metrics"]["cvssMetricV30"][0]["cvssData"]["baseScore"].as_f64())
            .or_else(|| cve["metrics"]["cvssMetricV2"][0]["cvssData"]["baseScore"].as_f64())
            .map(|s| (s as f32 * 10.0).round() / 10.0);

        let severity = score
            .map(classify_cvss_score)
            .unwrap_or(CveSeverity::Unknown);

        entries.push(CveEntry {
            id: id.to_string(),
            severity,
            cvss_score: score,
            description,
            reference_url: format!("https://nvd.nist.gov/vuln/detail/{id}"),
        });
    }

    entries.sort_by_key(|c| cve_severity_rank(&c.severity));
    NvdLookupOutcome::Found(entries)
}

fn is_high_exposure_package(pkg: &OutdatedPackage) -> bool {
    let s = format!("{} {}", pkg.name, pkg.package_id).to_lowercase();
    s.contains("firefox")
        || s.contains("chrome")
        || s.contains("edge")
        || s.contains("brave")
        || s.contains("opera")
        || s.contains("7zip")
        || s.contains("7-zip")
        || s.contains("winrar")
        || s.contains("vlc")
        || s.contains("git")
        || s.contains("python")
        || s.contains("node")
        || s.contains("openssl")
        || s.contains("curl")
        || s.contains("java")
        || s.contains("adobe")
}

fn parse_ai_severity(raw: &str) -> CveSeverity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "critique" => CveSeverity::Critical,
        "high" | "elevee" | "élevée" | "haute" => CveSeverity::High,
        "medium" | "moderee" | "modérée" | "moyenne" => CveSeverity::Medium,
        "low" | "faible" => CveSeverity::Low,
        "none" | "aucune" | "ras" => CveSeverity::None,
        _ => CveSeverity::Unknown,
    }
}

/// Vérifie automatiquement les vulnérabilités (CVE réelles NVD + synthèse IA optionnelle si configurée).
pub async fn check_outdated_packages_vulnerabilities(
    packages: Vec<OutdatedPackage>,
    ai_config: Option<AiConfig>,
) -> Result<Vec<PackageVulnerabilityReport>, String> {
    let mut subset: Vec<OutdatedPackage> = packages.into_iter().take(12).collect();
    if subset.is_empty() {
        return Ok(Vec::new());
    }
    // Priorise les logiciels à forte surface d'attaque pour les 5 requêtes NVD autorisées / 30 s
    subset.sort_by_key(|p| !is_high_exposure_package(p));

    // Phase 1 : Interrogation NVD (max 5 paquets pour respecter la limite NIST + circuit-breaker immédiat)
    let mut base_reports: Vec<PackageVulnerabilityReport> = Vec::with_capacity(subset.len());
    let mut nvd_available = true;
    for (idx, pkg) in subset.iter().enumerate() {
        let cves = if nvd_available && idx < 5 {
            let term = extract_cve_search_term(&pkg.name, &pkg.package_id);
            match query_nvd_cves(&term).await {
                NvdLookupOutcome::Found(list) => list,
                NvdLookupOutcome::RateLimitedOrOffline => {
                    nvd_available = false;
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        let highest = cves
            .iter()
            .min_by_key(|c| cve_severity_rank(&c.severity))
            .map(|c| c.severity.clone())
            .unwrap_or(CveSeverity::None);
        let source = if cves.is_empty() { "clean" } else { "nvd" }.to_string();

        base_reports.push(PackageVulnerabilityReport {
            package_id: pkg.package_id.clone(),
            name: pkg.name.clone(),
            highest_severity: highest,
            cves,
            ai_summary: None,
            source,
        });
    }

    // Phase 2 : Enrichissement IA automatique en un seul appel batch (si un moteur IA est configuré)
    if let Some(cfg) = ai_config {
        let should_call_ai = match cfg.provider {
            crate::domain::diagnostics::AiProvider::Ollama => !cfg.endpoint.trim().is_empty(),
            crate::domain::diagnostics::AiProvider::OpenaiCompatible => cfg
                .api_key
                .as_ref()
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false),
        };

        if should_call_ai {
            let input_payload: Vec<serde_json::Value> = subset
                .iter()
                .zip(base_reports.iter())
                .map(|(pkg, rep)| {
                    serde_json::json!({
                        "package_id": pkg.package_id,
                        "name": pkg.name,
                        "installed_version": pkg.installed_version,
                        "available_version": pkg.available_version,
                        "nvd_cves": rep.cves.iter().map(|c| serde_json::json!({
                            "id": c.id,
                            "cvss": c.cvss_score,
                            "description": c.description,
                        })).collect::<Vec<_>>()
                    })
                })
                .collect();

            let system_prompt = r#"Tu es un analyste cybersécurité senior spécialisé en gestion des vulnérabilités logicielles.
On te fournit une liste de logiciels obsolètes (version installée vs disponible) et les éventuelles CVE réelles issues de la base NIST NVD.

RÈGLES STRICTES :
1. N'INVENTE JAMAIS de numéro de CVE. Cite uniquement les identifiants CVE présents dans `nvd_cves`.
2. Pour chaque logiciel, évalue le niveau de risque sécurité de garder l'ancienne version (`critical`, `high`, `medium`, `low`, `none`) en tenant compte du type de logiciel (navigateurs, archiveurs 7-Zip, lecteurs multimédia, runtimes, outils réseau/Git/Python sont plus exposés).
3. Rédige une phrase courte et claire en français (`summary`) expliquant l'urgence de mise à jour.

Réponds UNIQUEMENT en JSON valide :
{"items": [{"package_id": "...", "severity": "critical|high|medium|low|none", "summary": "1 phrase claire en français"}]}"#;

            let user_prompt = format!(
                "Logiciels obsolètes à analyser :\n{}",
                serde_json::to_string(&input_payload).unwrap_or_default()
            );

            #[derive(Deserialize)]
            struct AiItem {
                package_id: String,
                severity: String,
                summary: String,
            }
            #[derive(Deserialize)]
            struct AiResp {
                items: Vec<AiItem>,
            }

            if let Ok(raw) = request_json_completion(&cfg, system_prompt, &user_prompt).await {
                if let Ok(parsed) = serde_json::from_str::<AiResp>(&raw) {
                    let map: HashMap<String, AiItem> = parsed
                        .items
                        .into_iter()
                        .map(|i| (i.package_id.to_lowercase(), i))
                        .collect();

                    for rep in &mut base_reports {
                        if let Some(ai) = map.get(&rep.package_id.to_lowercase()) {
                            rep.ai_summary = Some(ai.summary.clone());
                            let ai_sev = parse_ai_severity(&ai.severity);
                            if rep.cves.is_empty() {
                                rep.highest_severity = ai_sev;
                                rep.source = "ai_estimate".into();
                            } else {
                                if cve_severity_rank(&ai_sev)
                                    < cve_severity_rank(&rep.highest_severity)
                                {
                                    rep.highest_severity = ai_sev;
                                }
                                rep.source = "nvd_and_ai".into();
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(base_reports)
}
