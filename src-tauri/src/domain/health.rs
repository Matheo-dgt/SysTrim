use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub timestamp: DateTime<Utc>,
    pub cpu_temp_c: Option<f32>,
    pub cpu_usage_percent: f32,
    pub gpu_temp_c: Option<f32>,
    pub gpu_usage_percent: Option<u8>,
    pub ram_used_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryHistoryResponse {
    pub window_minutes: u32,
    pub sample_interval_secs: u64,
    pub samples: Vec<TelemetrySample>,
}

pub fn classify_temperature(temp_c: f32) -> ThermalStatus {
    if temp_c >= 85.0 {
        return ThermalStatus::Hot;
    }
    if temp_c >= 72.0 {
        return ThermalStatus::Warm;
    }
    ThermalStatus::Normal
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
        assert_eq!(compute_health_score(&sensors, &disks, 50.0, None), 67);
    }
}
