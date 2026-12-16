use crate::domain::health::{TelemetryHistoryResponse, TelemetrySample};
use chrono::{Duration, Utc};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

const MAX_SAMPLES: usize = 4320; // 6 heures à 1 mesure / 5 s

static HISTORY: OnceLock<Mutex<VecDeque<TelemetrySample>>> = OnceLock::new();

fn store() -> &'static Mutex<VecDeque<TelemetrySample>> {
    HISTORY.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_SAMPLES)))
}

pub fn push_sample(sample: TelemetrySample) {
    let Ok(mut guard) = store().lock() else {
        return;
    };
    if guard.len() >= MAX_SAMPLES {
        guard.pop_front();
    }
    guard.push_back(sample);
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

pub fn start_background_sampler() {
    std::thread::spawn(|| {
        let mut sys = sysinfo::System::new();
        let mut components = sysinfo::Components::new_with_refreshed_list();
        // Premier rafraîchissement CPU pour amorcer le delta sysinfo
        sys.refresh_cpu_usage();
        std::thread::sleep(std::time::Duration::from_millis(250));

        loop {
            let sample =
                crate::infrastructure::system::hardware_probe::capture_quick_sample_reusing(
                    &mut sys,
                    &mut components,
                );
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
