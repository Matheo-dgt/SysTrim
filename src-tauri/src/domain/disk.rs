use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiskCategory {
    SystemCache,
    GpuShader,
    DevCache,
    StaleProject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTarget {
    pub id: String,
    pub name: String,
    pub category: DiskCategory,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub safe_to_clean: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskScanReport {
    pub generated_at: DateTime<Utc>,
    pub scan_duration_ms: u128,
    pub total_reclaimable_bytes: u64,
    pub targets: Vec<DiskTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanResult {
    pub path: String,
    pub freed_bytes: u64,
    pub removed_entries: usize,
    pub warnings: Vec<String>,
}

/// Garde-fou métier : empêche toute suppression en dehors des caches connus ou `node_modules`/`target`.
pub fn is_safe_cleanup_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_lowercase();
    if normalized.len() < 8 {
        return false;
    }

    let trimmed = normalized.trim_end_matches(['\\', '/']);
    if matches!(
        trimmed,
        "c:" | "c:\\windows" | "c:\\program files" | "c:\\users" | "/" | "/home" | "/usr" | "/etc"
    ) {
        return false;
    }

    let file_name = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    matches!(
        file_name,
        "temp"
            | "tmp"
            | "d3dscache"
            | "dxcache"
            | "glcache"
            | "cache"
            | "npm-cache"
            | "thumbnails"
            | "crashdumps"
            | "mesa_shader_cache"
            | "node_modules"
            | "target"
            | "trash"
    ) || normalized.contains("\\cache\\")
        || normalized.contains("/.cache/")
        || normalized.contains("\\temp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_paths_and_allows_safe_caches() {
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Windows")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Users")));
        assert!(!is_safe_cleanup_path(Path::new("/")));
        assert!(!is_safe_cleanup_path(Path::new("/etc")));
        assert!(is_safe_cleanup_path(Path::new(
            r"C:\Users\mathe\AppData\Local\Temp"
        )));
        assert!(is_safe_cleanup_path(Path::new(
            r"C:\Users\mathe\Documents\Projets\App\node_modules"
        )));
        assert!(is_safe_cleanup_path(Path::new(
            "/home/alice/.cache/thumbnails"
        )));
    }
}
