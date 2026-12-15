use crate::diagnostics::{AiConfig, AiProvider};
use crate::telemetry_history::{push_sample, TelemetrySample};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{Components, Disks, System};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ThermalStatus {
    Normal,
    Warm,
    Hot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalSensor {
    pub label: String,
    pub temperature_c: f32,
    pub max_c: Option<f32>,
    pub critical_c: Option<f32>,
    pub status: ThermalStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuTelemetry {
    pub name: String,
    pub temperature_c: Option<f32>,
    pub utilization_percent: Option<u8>,
    pub vram_used_mb: Option<u32>,
    pub vram_total_mb: Option<u32>,
    pub fan_percent: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskHealth {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_gb: f32,
    pub used_gb: f32,
    pub free_percent: u8,
    pub smart_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatteryHealth {
    pub present: bool,
    pub charge_percent: Option<u8>,
    pub status: String,
    pub wear_percent: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub generated_at: DateTime<Utc>,
    pub os_family: String,
    pub health_score: u8,
    pub cpu_brand: String,
    pub cpu_temp_c: Option<f32>,
    pub cpu_usage_percent: f32,
    pub ram_used_gb: f32,
    pub ram_total_gb: f32,
    pub uptime_hours: u64,
    pub sensors: Vec<ThermalSensor>,
    pub gpu: Option<GpuTelemetry>,
    pub disks: Vec<DiskHealth>,
    pub battery: BatteryHealth,
    pub sensor_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthAiAdvice {
    pub component: String,
    pub status: String,
    pub diagnosis: String,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthAiReport {
    pub provider_used: String,
    pub model_used: String,
    pub summary: String,
    pub advice: Vec<HealthAiAdvice>,
    pub raw_response: Option<String>,
}

pub fn classify_temperature(temp_c: f32) -> ThermalStatus {
    if temp_c >= 85.0 {
        ThermalStatus::Hot
    } else if temp_c >= 72.0 {
        ThermalStatus::Warm
    } else {
        ThermalStatus::Normal
    }
}

pub fn compute_health_score(
    sensors: &[ThermalSensor],
    disks: &[DiskHealth],
    ram_percent: f32,
    battery_wear: Option<u8>,
) -> u8 {
    let mut score: i32 = 100;

    for s in sensors {
        match s.status {
            ThermalStatus::Hot => score -= 18,
            ThermalStatus::Warm => score -= 6,
            ThermalStatus::Normal => {}
        }
    }

    for d in disks {
        if d.free_percent < 10 {
            score -= 15;
        } else if d.free_percent < 18 {
            score -= 6;
        }
        if !d.smart_status.eq_ignore_ascii_case("ok")
            && !d.smart_status.eq_ignore_ascii_case("non disponible")
        {
            score -= 25;
        }
    }

    if ram_percent >= 90.0 {
        score -= 10;
    }

    if let Some(wear) = battery_wear {
        if wear >= 35 {
            score -= 10;
        }
    }

    score.clamp(0, 100) as u8
}

/// Tente de lire la télémétrie NVIDIA via `nvidia-smi` (fonctionne sur Windows & Linux sans droits admin).
fn query_nvidia_gpu() -> Option<GpuTelemetry> {
    use std::process::Command;

    let mut cmd = Command::new("nvidia-smi");
    cmd.args([
        "--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,fan.speed",
        "--format=csv,noheader,nounits",
    ]);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()?
        .trim()
        .to_string();
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 5 {
        return None;
    }

    Some(GpuTelemetry {
        name: parts[0].to_string(),
        temperature_c: parts[1].parse::<f32>().ok(),
        utilization_percent: parts[2].parse::<u8>().ok(),
        vram_used_mb: parts[3].parse::<u32>().ok(),
        vram_total_mb: parts[4].parse::<u32>().ok(),
        fan_percent: parts.get(5).and_then(|v| v.parse::<u8>().ok()),
    })
}

#[cfg(target_os = "windows")]
type WindowsExtraSensors = (
    Option<f32>,
    Vec<ThermalSensor>,
    BatteryHealth,
    Vec<(String, String)>,
);

#[cfg(target_os = "windows")]
fn query_windows_extra_sensors() -> WindowsExtraSensors {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let script = r#"$out = [PSCustomObject]@{
    cpu_temp = $null
    temps = @()
    battery_present = $false
    battery_charge = $null
    battery_status = 'Secteur / PC fixe'
    smart = @()
}
# 1. LibreHardwareMonitor / OpenHardwareMonitor (température CPU Package exacte si lancé)
foreach ($ns in @('root/LibreHardwareMonitor', 'root/OpenHardwareMonitor')) {
    if ($null -eq $out.cpu_temp) {
        try {
            $lhm = Get-CimInstance -Namespace $ns -ClassName Sensor -ErrorAction Stop |
                Where-Object { $_.SensorType -eq 'Temperature' -and ($_.Name -match 'CPU Package|Core \(Tctl|Package') } |
                Select-Object -First 1
            if ($lhm -and $lhm.Value -gt 5 -and $lhm.Value -lt 125) {
                $out.cpu_temp = [Math]::Round([double]$lhm.Value, 1)
                $out.temps += [PSCustomObject]@{ label="CPU ($($lhm.Name))"; temp=$out.cpu_temp }
            }
        } catch {}
    }
}
# 2. Compteur de performance thermique Windows (souvent lisible SANS droits administrateur)
try {
    $perfZones = Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction Stop
    foreach ($z in $perfZones) {
        if ($z.Temperature -gt 273 -and $z.Temperature -lt 400) {
            $c = [Math]::Round($z.Temperature - 273.15, 1)
            $lbl = if ($z.Name) { "Zone thermique ($($z.Name))" } else { 'Zone thermique CPU/Carte mère' }
            $out.temps += [PSCustomObject]@{ label=$lbl; temp=$c }
            if ($null -eq $out.cpu_temp) { $out.cpu_temp = $c }
        }
    }
} catch {}
# 3. Fallback WMI ACPI (avec droits administrateur)
if ($out.temps.Count -eq 0) {
    try {
        $tz = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop
        foreach ($z in $tz) {
            $c = [Math]::Round(($z.CurrentTemperature / 10.0) - 273.15, 1)
            if ($c -gt 5 -and $c -lt 125) {
                $out.temps += [PSCustomObject]@{ label="Zone ACPI ($($z.InstanceName))"; temp=$c }
                if ($null -eq $out.cpu_temp) { $out.cpu_temp = $c }
            }
        }
    } catch {}
}
try {
    $bat = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
    if ($bat) {
        $out.battery_present = $true
        $out.battery_charge = [int]$bat.EstimatedChargeRemaining
        $out.battery_status = if ($bat.BatteryStatus -eq 2) { 'En charge / Secteur' } else { 'Sur batterie' }
    }
} catch {}
try {
    $drives = Get-CimInstance Win32_DiskDrive -ErrorAction Stop
    foreach ($d in $drives) {
        $out.smart += [PSCustomObject]@{ model=$d.Model; status=$d.Status }
    }
} catch {}
$out | ConvertTo-Json -Compress"#;

    let default_bat = BatteryHealth {
        present: false,
        charge_percent: None,
        status: "Non détectée".into(),
        wear_percent: None,
    };

    let Ok(output) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return (None, vec![], default_bat, vec![]);
    };

    #[derive(Deserialize)]
    struct RawTemp {
        label: String,
        temp: f32,
    }
    #[derive(Deserialize)]
    struct RawSmart {
        model: String,
        status: String,
    }
    #[derive(Deserialize)]
    struct RawOut {
        cpu_temp: Option<f32>,
        temps: Option<Vec<RawTemp>>,
        battery_present: Option<bool>,
        battery_charge: Option<u8>,
        battery_status: Option<String>,
        smart: Option<Vec<RawSmart>>,
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let Ok(parsed) = serde_json::from_str::<RawOut>(&stdout) else {
        return (None, vec![], default_bat, vec![]);
    };

    let sensors = parsed
        .temps
        .unwrap_or_default()
        .into_iter()
        .map(|t| ThermalSensor {
            label: t.label,
            temperature_c: t.temp,
            max_c: None,
            critical_c: Some(100.0),
            status: classify_temperature(t.temp),
        })
        .collect();

    let battery = BatteryHealth {
        present: parsed.battery_present.unwrap_or(false),
        charge_percent: parsed.battery_charge,
        status: parsed
            .battery_status
            .unwrap_or_else(|| "Secteur / PC fixe".into()),
        wear_percent: None,
    };

    let smart = parsed
        .smart
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.model, s.status))
        .collect();

    (parsed.cpu_temp, sensors, battery, smart)
}

#[cfg(target_os = "linux")]
fn query_linux_battery() -> BatteryHealth {
    use std::fs;
    let base = std::path::Path::new("/sys/class/power_supply/BAT0");
    if !base.exists() {
        return BatteryHealth {
            present: false,
            charge_percent: None,
            status: "Secteur / PC fixe".into(),
            wear_percent: None,
        };
    }

    let charge = fs::read_to_string(base.join("capacity"))
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok());
    let status = fs::read_to_string(base.join("status"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "Inconnu".into());

    let full = fs::read_to_string(base.join("energy_full"))
        .or_else(|_| fs::read_to_string(base.join("charge_full")))
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok());
    let design = fs::read_to_string(base.join("energy_full_design"))
        .or_else(|_| fs::read_to_string(base.join("charge_full_design")))
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok());

    let wear_percent = match (full, design) {
        (Some(f), Some(d)) if d > 0.0 => Some(((1.0 - (f / d)).clamp(0.0, 1.0) * 100.0) as u8),
        _ => None,
    };

    BatteryHealth {
        present: true,
        charge_percent: charge,
        status,
        wear_percent,
    }
}

pub fn collect_health_report() -> HealthReport {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(200));
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "CPU".into());
    let cpu_usage_percent = sys.global_cpu_usage();
    let ram_total_gb = (sys.total_memory() as f32) / (1024.0 * 1024.0 * 1024.0);
    let ram_used_gb = (sys.used_memory() as f32) / (1024.0 * 1024.0 * 1024.0);
    let ram_percent = if ram_total_gb > 0.0 {
        (ram_used_gb / ram_total_gb) * 100.0
    } else {
        0.0
    };
    let uptime_hours = System::uptime() / 3600;

    // 1. Capteurs via sysinfo (très complet sur Linux hwmon, partiel sur Windows)
    let components = Components::new_with_refreshed_list();
    let mut sensors: Vec<ThermalSensor> = components
        .iter()
        .filter_map(|c| {
            let temp = c.temperature()?;
            if temp <= 0.0 || temp > 130.0 {
                return None;
            }
            Some(ThermalSensor {
                label: c.label().to_string(),
                temperature_c: (temp * 10.0).round() / 10.0,
                max_c: c.max().map(|m| (m * 10.0).round() / 10.0),
                critical_c: c.critical().map(|m| (m * 10.0).round() / 10.0),
                status: classify_temperature(temp),
            })
        })
        .collect();

    // 2. GPU NVIDIA si présent (Windows & Linux)
    let gpu = query_nvidia_gpu();
    if let Some(ref g) = gpu {
        if let Some(temp) = g.temperature_c {
            sensors.push(ThermalSensor {
                label: format!("GPU ({})", g.name),
                temperature_c: temp,
                max_c: None,
                critical_c: Some(90.0),
                status: classify_temperature(temp),
            });
        }
    }

    // 3. Compléments spécifiques OS (CPU / ACPI / Batterie / SMART)
    #[cfg(target_os = "windows")]
    let (win_cpu_temp, extra_sensors, battery, smart_list) = query_windows_extra_sensors();
    #[cfg(target_os = "windows")]
    {
        for extra in extra_sensors {
            if !sensors.iter().any(|s| s.label == extra.label) {
                sensors.push(extra);
            }
        }
    }

    #[cfg(target_os = "linux")]
    let (win_cpu_temp, battery, smart_list): (
        Option<f32>,
        BatteryHealth,
        Vec<(String, String)>,
    ) = (None, query_linux_battery(), vec![]);

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let (win_cpu_temp, battery, smart_list): (
        Option<f32>,
        BatteryHealth,
        Vec<(String, String)>,
    ) = (
        None,
        BatteryHealth {
            present: false,
            charge_percent: None,
            status: "Non disponible".into(),
            wear_percent: None,
        },
        vec![],
    );

    let cpu_temp_c = win_cpu_temp.or_else(|| {
        sensors
            .iter()
            .find(|s| {
                let l = s.label.to_lowercase();
                l.contains("cpu")
                    || l.contains("package")
                    || l.contains("tctl")
                    || l.contains("core")
                    || l.contains("k10temp")
                    || l.contains("therm")
            })
            .map(|s| s.temperature_c)
    });

    let default_smart = smart_list
        .first()
        .map(|(_, status)| status.clone())
        .unwrap_or_else(|| "OK".into());

    // 4. Disques montés
    let sys_disks = Disks::new_with_refreshed_list();
    let disks: Vec<DiskHealth> = sys_disks
        .iter()
        .filter(|d| d.total_space() > 1024 * 1024 * 1024)
        .map(|d| {
            let total_gb = (d.total_space() as f32) / (1024.0 * 1024.0 * 1024.0);
            let avail_gb = (d.available_space() as f32) / (1024.0 * 1024.0 * 1024.0);
            let used_gb = (total_gb - avail_gb).max(0.0);
            let free_percent = if total_gb > 0.0 {
                ((avail_gb / total_gb) * 100.0).round() as u8
            } else {
                0
            };
            DiskHealth {
                name: d.name().to_string_lossy().to_string(),
                mount_point: d.mount_point().to_string_lossy().to_string(),
                fs_type: d.file_system().to_string_lossy().to_string(),
                total_gb: (total_gb * 10.0).round() / 10.0,
                used_gb: (used_gb * 10.0).round() / 10.0,
                free_percent,
                smart_status: default_smart.clone(),
            }
        })
        .collect();

    let sensor_note = if cpu_temp_c.is_none() {
        Some(
            "La température CPU directe n'est pas exposée par le BIOS Windows sans pilote matériel. Lancez SysTrim en administrateur ou utilisez LibreHardwareMonitor en arrière-plan pour obtenir la température CPU Package exacte."
                .into(),
        )
    } else {
        None
    };

    let os_family = crate::platform::current_os_family().to_string();
    let health_score = compute_health_score(&sensors, &disks, ram_percent, battery.wear_percent);

    // Enregistre également ce point dans l'historique temps réel
    push_sample(TelemetrySample {
        timestamp: Utc::now(),
        cpu_temp_c,
        cpu_usage_percent: (cpu_usage_percent * 10.0).round() / 10.0,
        gpu_temp_c: gpu.as_ref().and_then(|g| g.temperature_c),
        gpu_usage_percent: gpu.as_ref().and_then(|g| g.utilization_percent),
        ram_used_percent: (ram_percent * 10.0).round() / 10.0,
    });

    HealthReport {
        generated_at: Utc::now(),
        os_family,
        health_score,
        cpu_brand,
        cpu_temp_c,
        cpu_usage_percent: (cpu_usage_percent * 10.0).round() / 10.0,
        ram_used_gb: (ram_used_gb * 10.0).round() / 10.0,
        ram_total_gb: (ram_total_gb * 10.0).round() / 10.0,
        uptime_hours,
        sensors,
        gpu,
        disks,
        battery,
        sensor_note,
    }
}

/// Capture légère dédiée au sampler d'historique en arrière-plan (CPU, GPU, RAM toutes les 5 s).
pub fn capture_quick_sample() -> TelemetrySample {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(150));
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_usage_percent = (sys.global_cpu_usage() * 10.0).round() / 10.0;
    let total_mem = sys.total_memory().max(1) as f32;
    let ram_used_percent = ((sys.used_memory() as f32 / total_mem) * 1000.0).round() / 10.0;

    let components = Components::new_with_refreshed_list();
    #[allow(unused_mut)]
    let mut cpu_temp_c = components.iter().find_map(|c| {
        let l = c.label().to_lowercase();
        let t = c.temperature()?;
        if t > 5.0
            && t < 125.0
            && (l.contains("cpu")
                || l.contains("package")
                || l.contains("tctl")
                || l.contains("core")
                || l.contains("k10temp"))
        {
            Some((t * 10.0).round() / 10.0)
        } else {
            None
        }
    });

    #[cfg(target_os = "windows")]
    if cpu_temp_c.is_none() {
        let (win_cpu, _, _, _) = query_windows_extra_sensors();
        cpu_temp_c = win_cpu;
    }

    let gpu = query_nvidia_gpu();

    TelemetrySample {
        timestamp: Utc::now(),
        cpu_temp_c,
        cpu_usage_percent,
        gpu_temp_c: gpu.as_ref().and_then(|g| g.temperature_c),
        gpu_usage_percent: gpu.as_ref().and_then(|g| g.utilization_percent),
        ram_used_percent,
    }
}

/// Demande à Ollama (local) ou à une API compatible OpenAI d'analyser l'état matériel du PC.
pub async fn analyze_health_with_ai(
    report: HealthReport,
    config: AiConfig,
) -> Result<HealthAiReport, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .build()
        .map_err(|e| format!("Client HTTP impossible à créer : {e}"))?;

    let system_prompt = r#"Tu es un technicien matériel et ingénieur système expert (PC fixes et portables Windows/Linux).
Analyse ce bilan de santé matériel (températures, GPU, charge CPU, RAM, espace disque, batterie).
Donne un avis concret, rassurant quand tout va bien, et précis quand un composant chauffe, manque de place ou vieillit.
Réponds UNIQUEMENT en JSON valide suivant exactement ce format :
{
  "summary": "Synthèse globale de l'état matériel en 2 phrases en français",
  "advice": [
    {
      "component": "CPU | GPU | Stockage | Mémoire RAM | Batterie",
      "status": "Bon | À surveiller | Critique",
      "diagnosis": "Explication claire de ce qu'indiquent les mesures",
      "actions": ["Action concrète 1", "Action concrète 2"]
    }
  ]
}"#;

    let user_prompt = format!(
        "Voici le bilan matériel mesuré :\n{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );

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
                return Err(format!("L'API IA a renvoyé HTTP {}", resp.status()));
            }
            let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            val["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string()
        }
    };

    #[derive(Deserialize)]
    struct Parsed {
        summary: String,
        advice: Vec<HealthAiAdvice>,
    }

    let provider_used = match config.provider {
        AiProvider::Ollama => "Ollama (Local)".to_string(),
        AiProvider::OpenaiCompatible => "API compatible OpenAI".to_string(),
    };

    if let Ok(parsed) = serde_json::from_str::<Parsed>(&raw_text) {
        Ok(HealthAiReport {
            provider_used,
            model_used: config.model,
            summary: parsed.summary,
            advice: parsed.advice,
            raw_response: None,
        })
    } else {
        Ok(HealthAiReport {
            provider_used,
            model_used: config.model,
            summary: "Analyse matérielle reçue en texte libre.".into(),
            advice: vec![],
            raw_response: Some(raw_text),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_temperatures_accurately() {
        assert_eq!(classify_temperature(48.5), ThermalStatus::Normal);
        assert_eq!(classify_temperature(76.0), ThermalStatus::Warm);
        assert_eq!(classify_temperature(89.2), ThermalStatus::Hot);
    }

    #[test]
    fn computes_health_score_with_thermal_and_disk_penalties() {
        let sensors = vec![ThermalSensor {
            label: "CPU".into(),
            temperature_c: 88.0,
            max_c: None,
            critical_c: None,
            status: ThermalStatus::Hot,
        }];
        let disks = vec![DiskHealth {
            name: "SSD".into(),
            mount_point: "C:\\".into(),
            fs_type: "NTFS".into(),
            total_gb: 500.0,
            used_gb: 465.0,
            free_percent: 7,
            smart_status: "OK".into(),
        }];
        // 100 - 18 (hot) - 15 (<10% free disk) = 67
        assert_eq!(compute_health_score(&sensors, &disks, 50.0, None), 67);
    }
}
