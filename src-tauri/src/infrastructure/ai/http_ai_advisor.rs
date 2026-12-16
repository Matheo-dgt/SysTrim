use crate::domain::diagnostics::{
    AiConfig, AiDiagnosisReport, AiProvider, DiagnosticDigest, DiagnosticFinding, LogCluster,
};
use crate::domain::health::{HealthAiAdvice, HealthAiReport, HealthReport};
use serde::Deserialize;

/// Appel HTTP unifié vers Ollama (local) ou toute API compatible OpenAI (évite toute duplication).
async fn request_json_completion(
    config: &AiConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .build()
        .map_err(|e| format!("Client HTTP impossible à initialiser : {e}"))?;

    match config.provider {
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
                return Err(format!("L'API IA a renvoyé HTTP {}", resp.status()));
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

    let system_prompt = r#"Tu es un ingénieur système senior Windows et Linux.
Analyse ce résumé ANONYMISÉ de logs système et d'entrées de démarrage fantômes.
RÈGLES STRICTES : ignore le bruit normal, ne propose jamais de commande destructive aveugle.
Réponds UNIQUEMENT en JSON valide :
{"summary": "2 phrases en français", "findings": [{"title": "...", "severity": "critical|warning|info", "category": "...", "root_cause": "...", "evidence": "...", "recommended_steps": ["..."], "suggested_rule_id": null}]}"#;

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
    let system_prompt = r#"Tu es un technicien matériel et ingénieur système expert (Windows/Linux).
Analyse ce bilan matériel (températures, GPU, CPU, RAM, disques, batterie).
Réponds UNIQUEMENT en JSON valide :
{"summary": "2 phrases en français", "advice": [{"component": "CPU|GPU|Stockage|Mémoire RAM|Batterie", "status": "Bon|À surveiller|Critique", "diagnosis": "...", "actions": ["..."]}]}"#;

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
