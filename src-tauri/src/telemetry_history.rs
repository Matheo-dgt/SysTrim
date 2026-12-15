use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

const MAX_SAMPLES: usize = 4320; // 6 heures à 1 mesure toutes les 5 secondes (~350 Ko en RAM)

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

static HISTORY: OnceLock<Mutex<VecDeque<TelemetrySample>>> = OnceLock::new();

fn store() -> &'static Mutex<VecDeque<TelemetrySample>> {
    HISTORY.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_SAMPLES)))
}

pub fn push_sample(sample: TelemetrySample) {
    if let Ok(mut guard) = store().lock() {
        if guard.len() >= MAX_SAMPLES {
            guard.pop_front();
        }
        guard.push_back(sample);
    }
}

pub fn query_history(window_minutes: u32) -> TelemetryHistoryResponse {
    let clamped = window_minutes.clamp(1, 360);
    let cutoff = Utc::now() - Duration::minutes(i64::from(clamped));

    let samples = store()
        .lock()
        .map(|guard| {
            guard
                .iter()
                .filter(|s| s.timestamp >= cutoff)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    TelemetryHistoryResponse {
        window_minutes: clamped,
        sample_interval_secs: 5,
        samples,
    }
}

/// Lance un thread léger en arrière-plan qui capture CPU/GPU/RAM toutes les 5 secondes.
pub fn start_background_sampler() {
    std::thread::spawn(|| {
        loop {
            let sample = crate::health::capture_quick_sample();
            push_sample(sample);
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_filters_telemetry_samples_by_window() {
        let now = Utc::now();
        push_sample(TelemetrySample {
            timestamp: now - Duration::minutes(40),
            cpu_temp_c: Some(55.0),
            cpu_usage_percent: 20.0,
            gpu_temp_c: Some(48.0),
            gpu_usage_percent: Some(10),
            ram_used_percent: 50.0,
        });
        push_sample(TelemetrySample {
            timestamp: now - Duration::minutes(2),
            cpu_temp_c: Some(63.5),
            cpu_usage_percent: 35.0,
            gpu_temp_c: Some(61.0),
            gpu_usage_percent: Some(42),
            ram_used_percent: 54.0,
        });

        let recent = query_history(5);
        assert!(recent.samples.iter().any(|s| s.cpu_temp_c == Some(63.5)));
        assert!(!recent.samples.iter().any(|s| s.cpu_temp_c == Some(55.0)));
    }
}
