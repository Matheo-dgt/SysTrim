use crate::domain::diagnostics::{build_digest, DiagnosticDigest, GhostEntry, RawLogEvent};
use chrono::Utc;

pub fn collect_system_diagnostics(days: u32) -> Result<DiagnosticDigest, String> {
    let clamped_days = days.clamp(1, 90);

    #[cfg(target_os = "windows")]
    {
        let events = collect_windows_events(clamped_days)?;
        let ghosts = detect_windows_ghost_startups();
        Ok(build_digest("windows", clamped_days, events, ghosts))
    }

    #[cfg(target_os = "linux")]
    {
        let events = collect_linux_events(clamped_days)?;
        let ghosts = detect_linux_ghost_autostarts();
        Ok(build_digest("linux", clamped_days, events, ghosts))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Ok(build_digest("unsupported", clamped_days, vec![], vec![]))
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_events(days: u32) -> Result<Vec<RawLogEvent>, String> {
    use serde::Deserialize;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let script = format!(
        r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$start = (Get-Date).AddDays(-{days})
$events = @()
foreach ($log in @('System', 'Application', 'Microsoft-Windows-Diagnostics-Performance/Operational')) {{
    try {{
        $batch = Get-WinEvent -FilterHashtable @{{ LogName=$log; Level=1,2,3; StartTime=$start }} -MaxEvents 400 -ErrorAction SilentlyContinue
        if ($batch) {{
            foreach ($e in $batch) {{
                $events += [PSCustomObject]@{{
                    source = $e.ProviderName
                    event_id = $e.Id
                    level = $e.LevelDisplayName
                    timestamp = $e.TimeCreated.ToString('o')
                    message = if ($e.Message) {{ $e.Message.Substring(0, [Math]::Min(320, $e.Message.Length)) }} else {{ '' }}
                }}
            }}
        }}
    }} catch {{}}
}}
if ($events.Count -eq 0) {{ '[]' }} else {{ $events | ConvertTo-Json -Compress }}"#
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| format!("Échec d'exécution PowerShell : {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "[]" {
        return Ok(Vec::new());
    }

    #[derive(Deserialize)]
    struct PsEvent {
        source: Option<String>,
        event_id: Option<u32>,
        level: Option<String>,
        timestamp: Option<String>,
        message: Option<String>,
    }

    let parsed: Vec<PsEvent> = if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<PsEvent>(&stdout)
            .map(|single| vec![single])
            .unwrap_or_default()
    };

    Ok(parsed
        .into_iter()
        .map(|p| RawLogEvent {
            source: p.source.unwrap_or_else(|| "Windows".into()),
            event_id: p.event_id,
            level: p.level.unwrap_or_else(|| "Warning".into()),
            timestamp: p.timestamp.unwrap_or_else(|| Utc::now().to_rfc3339()),
            message: p.message.unwrap_or_default(),
        })
        .collect())
}

#[cfg(target_os = "windows")]
fn detect_windows_ghost_startups() -> Vec<GhostEntry> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let script = r#"$ghosts = @()
$keys = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')
foreach ($k in $keys) {
    if (Test-Path $k) {
        $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
        foreach ($p in $props) {
            $cmd = [string]$p.Value
            $exe = if ($cmd -match '^"([^"]+)"') { $Matches[1] } else { ($cmd -split '\s+')[0] }
            $expanded = [Environment]::ExpandEnvironmentVariables($exe)
            if ($expanded -match '^[A-Za-z]:\\' -and -not (Test-Path $expanded)) {
                $ghosts += [PSCustomObject]@{ location=$k; name=$p.Name; missing_target=$expanded }
            }
        }
    }
}
if ($ghosts.Count -eq 0) { '[]' } else { $ghosts | ConvertTo-Json -Compress }"#;

    let Ok(output) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "[]" {
        return Vec::new();
    }

    if stdout.starts_with('[') {
        serde_json::from_str(&stdout).unwrap_or_default()
    } else {
        serde_json::from_str::<GhostEntry>(&stdout)
            .map(|single| vec![single])
            .unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_events(days: u32) -> Result<Vec<RawLogEvent>, String> {
    use chrono::DateTime;
    use std::process::Command;

    let since = format!("-{days} days");
    let output = Command::new("journalctl")
        .args([
            "--since",
            &since,
            "-p",
            "warning..emerg",
            "-n",
            "800",
            "--output=json",
            "--no-pager",
        ])
        .output()
        .map_err(|e| format!("Échec journalctl : {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut events = Vec::new();

    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let source = val
            .get("_SYSTEMD_UNIT")
            .or_else(|| val.get("SYSLOG_IDENTIFIER"))
            .and_then(|v| v.as_str())
            .unwrap_or("kernel")
            .to_string();
        let message = val
            .get("MESSAGE")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let priority = val.get("PRIORITY").and_then(|v| v.as_str()).unwrap_or("4");
        let level = match priority {
            "0" | "1" | "2" => "Critical",
            "3" => "Error",
            _ => "Warning",
        }
        .to_string();
        let timestamp = val
            .get("__REALTIME_TIMESTAMP")
            .and_then(|v| v.as_str())
            .and_then(|us| us.parse::<i64>().ok())
            .and_then(DateTime::from_timestamp_micros)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        events.push(RawLogEvent {
            source,
            event_id: None,
            level,
            timestamp,
            message,
        });
    }

    Ok(events)
}

#[cfg(target_os = "linux")]
fn detect_linux_ghost_autostarts() -> Vec<GhostEntry> {
    use std::fs;
    use std::path::Path;

    let mut ghosts = Vec::new();
    let Some(config_dir) = dirs::config_dir() else {
        return ghosts;
    };
    let Ok(entries) = fs::read_dir(config_dir.join("autostart")) else {
        return ghosts;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            if let Some(exec_val) = line.strip_prefix("Exec=") {
                let bin = exec_val
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches('"');
                if bin.starts_with('/') && !Path::new(bin).exists() {
                    ghosts.push(GhostEntry {
                        location: "~/.config/autostart".into(),
                        name: path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("entry")
                            .to_string(),
                        missing_target: bin.to_string(),
                    });
                }
            }
        }
    }

    ghosts
}
