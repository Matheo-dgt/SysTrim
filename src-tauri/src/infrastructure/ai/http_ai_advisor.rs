use crate::domain::diagnostics::{
    AiConfig, AiDiagnosisReport, AiProvider, DiagnosticDigest, DiagnosticFinding, LogCluster,
};
use crate::domain::health::{HealthAiAdvice, HealthAiReport, HealthReport};
use serde::Deserialize;
use std::sync::OnceLock;

static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_http_client() -> Result<&'static reqwest::Client, String> {
    if let Some(c) = HTTP_CLIENT.get() {
        return Ok(c);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .connect_timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("Client HTTP impossible à initialiser : {e}"))?;
    let _ = HTTP_CLIENT.set(client);
    HTTP_CLIENT
        .get()
        .ok_or_else(|| "Client HTTP indisponible.".to_string())
}

fn validate_ai_endpoint(endpoint: &str) -> Result<String, String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(
            "Adresse du serveur IA invalide : seuls les protocoles http:// et https:// sont autorisés."
                .into(),
        );
    }
    if trimmed.contains(char::is_whitespace) {
        return Err("L'adresse du serveur IA ne doit pas contenir d'espaces.".into());
    }
    Ok(trimmed.to_string())
}

/// Appel HTTP unifié vers Ollama (local) ou toute API compatible OpenAI (pool partagé, URL validée).
pub(crate) async fn request_json_completion(
    config: &AiConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, String> {
    let client = shared_http_client()?;
    let base_endpoint = validate_ai_endpoint(&config.endpoint)?;

    match config.provider {
        AiProvider::Ollama => {
            let url = format!("{base_endpoint}/api/chat");
            let body = serde_json::json!({
                "model": config.model,
                "stream": false,
                "format": "json",
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });

            let resp = client
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Impossible de joindre Ollama ({url}) : {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Ollama a renvoyé HTTP {}", resp.status()));
            }
            let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(val["message"]["content"].as_str().unwrap_or("").to_string())
        }
        AiProvider::OpenaiCompatible => {
            let url = if base_endpoint.ends_with("/chat/completions") {
                base_endpoint
            } else {
                format!("{base_endpoint}/chat/completions")
            };
            let body = serde_json::json!({
                "model": config.model.trim(),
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
            let status = resp.status();
            if !status.is_success() {
                let err_body = resp.text().await.unwrap_or_default();
                let detail: String = err_body.chars().take(300).collect();
                return Err(format!(
                    "L'API IA a renvoyé HTTP {status} sur {url} — {detail}"
                ));
            }
            let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(val["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string())
        }
    }
}

fn provider_label(provider: &AiProvider) -> String {
    match provider {
        AiProvider::Ollama => "Ollama (Local)".into(),
        AiProvider::OpenaiCompatible => "API compatible OpenAI".into(),
    }
}

pub async fn analyze_diagnostics(
    digest: DiagnosticDigest,
    config: AiConfig,
) -> Result<AiDiagnosisReport, String> {
    let compact_clusters: Vec<&LogCluster> = digest
        .clusters
        .iter()
        .filter(|c| !c.known_noise)
        .take(20)
        .collect();

    let payload = serde_json::json!({
        "os": digest.os_family,
        "days_analyzed": digest.days_analyzed,
        "raw_event_count": digest.raw_event_count,
        "ghost_entries": digest.ghost_entries,
        "clusters": compact_clusters,
    });

    let system_prompt = r#"Tu es un ingénieur système senior (SRE) spécialisé Windows et Linux.
Ta mission : analyser ce résumé ANONYMISÉ de journaux système et d'entrées de démarrage fantômes pour produire un diagnostic professionnel, concis et directement exploitable.

RÈGLES STRICTES :
1. Ignore le bruit normal de l'OS (ex: DistributedCOM 10016, tâches planifiées bénignes, événements isolés sans impact).
2. Regroupe les symptômes liés en 1 à 6 constats majeurs maximum, triés du plus critique au moins critique.
3. Ne donne JAMAIS de conseils vagues ("vérifiez vos logs", "mettez à jour votre système"). Sois précis et technique.
4. Pour CHAQUE constat, `recommended_steps` DOIT contenir 2 à 4 étapes concrètes et ordonnées pour CORRIGER le problème (commande PowerShell/CMD/bash exacte à exécuter, nom précis du service ou pilote à mettre à jour/réinstaller, chemin exact dans les Paramètres Windows ou systemd).
5. Ne propose JAMAIS de commande destructive aveugle (pas de suppression récursive risquée, pas de formatage, pas de modification registre sans sauvegarde).
6. Si le système semble globalement sain, dis-le clairement dans `summary` et limite les constats aux vraies pistes d'amélioration.

Réponds UNIQUEMENT en JSON valide (aucun texte avant ou après) :
{
  "summary": "Synthèse claire en 2 à 3 phrases en français : état global du PC, problème prioritaire s'il y en a un, et action n°1 recommandée.",
  "findings": [
    {
      "title": "Titre court et clair en français",
      "severity": "critical|warning|info",
      "category": "Pilote|Service|Stockage|Réseau|Sécurité|Démarrage|Système",
      "root_cause": "Explication technique claire de la cause racine et de l'impact réel sur la stabilité ou les performances.",
      "evidence": "Preuve exacte issue des logs (source, Event ID, nombre d'occurrences).",
      "recommended_steps": [
        "Étape 1 concrète (avec commande exacte entre backticks si applicable)",
        "Étape 2 concrète pour corriger ou vérifier la résolution"
      ],
      "suggested_rule_id": null
    }
  ]
}"#;

    let raw_text = request_json_completion(
        &config,
        system_prompt,
        &format!("Résumé anonymisé :\n{payload}"),
    )
    .await?;

    #[derive(Deserialize)]
    struct Parsed {
        summary: String,
        findings: Vec<DiagnosticFinding>,
    }

    let provider_used = provider_label(&config.provider);
    if let Ok(parsed) = serde_json::from_str::<Parsed>(&raw_text) {
        return Ok(AiDiagnosisReport {
            provider_used,
            model_used: config.model,
            summary: parsed.summary,
            findings: parsed.findings,
            raw_response: None,
        });
    }

    Ok(AiDiagnosisReport {
        provider_used,
        model_used: config.model,
        summary: "L'IA a répondu en texte libre.".into(),
        findings: vec![],
        raw_response: Some(raw_text),
    })
}

pub async fn analyze_health(
    report: HealthReport,
    config: AiConfig,
) -> Result<HealthAiReport, String> {
    let system_prompt = r#"Tu es un ingénieur matériel et performance système senior (Windows/Linux).
Analyse ce bilan matériel (températures CPU/GPU/SSD, charge, RAM, état SMART des disques, batterie, uptime).

RÈGLES STRICTES :
1. Base-toi uniquement sur les chiffres mesurés dans le bilan (ne devine pas de température manquante).
2. Évalue précisément les marges thermiques (ex: CPU/GPU < 75°C normal, 75-85°C à surveiller, > 85°C critique), la saturation RAM (> 85%), et l'espace disque libre (< 15%).
3. Pour chaque composant analysé, propose des actions concrètes et réalistes (courbe de ventilation, dépoussiérage/pâte thermique, nettoyage de caches, vérification SMART, calibrage batterie, etc.).

Réponds UNIQUEMENT en JSON valide (aucun texte avant ou après) :
{
  "summary": "Synthèse claire en 2 à 3 phrases en français sur la santé globale du matériel et la priorité n°1.",
  "advice": [
    {
      "component": "CPU|GPU|Stockage|Mémoire RAM|Batterie",
      "status": "Bon|À surveiller|Critique",
      "diagnosis": "Diagnostic précis basé sur les mesures réelles.",
      "actions": ["Action concrète 1", "Action concrète 2"]
    }
  ]
}"#;

    let user_prompt = format!(
        "Bilan matériel :\n{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    let raw_text = request_json_completion(&config, system_prompt, &user_prompt).await?;

    #[derive(Deserialize)]
    struct Parsed {
        summary: String,
        advice: Vec<HealthAiAdvice>,
    }

    let provider_used = provider_label(&config.provider);
    if let Ok(parsed) = serde_json::from_str::<Parsed>(&raw_text) {
        return Ok(HealthAiReport {
            provider_used,
            model_used: config.model,
            summary: parsed.summary,
            advice: parsed.advice,
            raw_response: None,
        });
    }

    Ok(HealthAiReport {
        provider_used,
        model_used: config.model,
        summary: "Analyse matérielle reçue en texte libre.".into(),
        advice: vec![],
        raw_response: Some(raw_text),
    })
}
