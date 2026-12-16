use crate::domain::health::{
    classify_temperature, compute_health_score, BatteryHealth, DiskHealth, GpuTelemetry,
    HealthReport, TelemetrySample, ThermalSensor,
};
use crate::infrastructure::persistence::memory_telemetry_buffer::push_sample;
use crate::infrastructure::system::current_os_family;
use chrono::Utc;
use std::sync::OnceLock;
use sysinfo::{Components, Disks, System};

static HAS_NVIDIA_SMI: OnceLock<bool> = OnceLock::new();

fn query_nvidia_gpu() -> Option<GpuTelemetry> {
    use std::process::Command;

    if let Some(false) = HAS_NVIDIA_SMI.get() {
        return None;
    }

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

    let output = match cmd.output() {
        Ok(o) => {
            let _ = HAS_NVIDIA_SMI.set(o.status.success());
            o
        }
        Err(_) => {
            let _ = HAS_NVIDIA_SMI.set(false);
            return None;
        }
    };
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
    use serde::Deserialize;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$out = [PSCustomObject]@{
    cpu_temp = $null
    temps = @()
    battery_present = $false
    battery_charge = $null
    battery_status = 'Secteur / PC fixe'
    smart = @()
}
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
    let cpu_usage_percent = (sys.global_cpu_usage() * 10.0).round() / 10.0;
    let ram_total_gb = (sys.total_memory() as f32) / (1024.0 * 1024.0 * 1024.0);
    let ram_used_gb = (sys.used_memory() as f32) / (1024.0 * 1024.0 * 1024.0);
    let ram_percent = if ram_total_gb > 0.0 {
        (ram_used_gb / ram_total_gb) * 100.0
    } else {
        0.0
    };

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

    #[cfg(target_os = "windows")]
    let (win_cpu_temp, extra_sensors, battery, smart_list) = query_windows_extra_sensors();
    #[cfg(target_os = "windows")]
    for extra in extra_sensors {
        if !sensors.iter().any(|s| s.label == extra.label) {
            sensors.push(extra);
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
            "La température CPU directe n'est pas exposée par le BIOS Windows sans pilote matériel. Lancez SysTrim en administrateur ou utilisez LibreHardwareMonitor en arrière-plan."
                .into(),
        )
    } else {
        None
    };

    let health_score = compute_health_score(&sensors, &disks, ram_percent, battery.wear_percent);

    push_sample(TelemetrySample {
        timestamp: Utc::now(),
        cpu_temp_c,
        cpu_usage_percent,
        gpu_temp_c: gpu.as_ref().and_then(|g| g.temperature_c),
        gpu_usage_percent: gpu.as_ref().and_then(|g| g.utilization_percent),
        ram_used_percent: (ram_percent * 10.0).round() / 10.0,
    });

    HealthReport {
        generated_at: Utc::now(),
        os_family: current_os_family().to_string(),
        health_score,
        cpu_brand,
        cpu_temp_c,
        cpu_usage_percent,
        ram_used_gb: (ram_used_gb * 10.0).round() / 10.0,
        ram_total_gb: (ram_total_gb * 10.0).round() / 10.0,
        uptime_hours: System::uptime() / 3600,
        sensors,
        gpu,
        disks,
        battery,
        sensor_note,
    }
}

/// Échantillon rapide et léger pour la boucle d'arrière-plan :
/// réutilise les instances `System` et `Components` sans jamais lancer de PowerShell WMI toutes les 5 s.
pub fn capture_quick_sample_reusing(
    sys: &mut System,
    components: &mut Components,
) -> TelemetrySample {
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    components.refresh(false);

    let cpu_usage_percent = (sys.global_cpu_usage() * 10.0).round() / 10.0;
    let total_mem = sys.total_memory().max(1) as f32;
    let ram_used_percent = ((sys.used_memory() as f32 / total_mem) * 1000.0).round() / 10.0;

    let cpu_temp_c = components.iter().find_map(|c| {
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
