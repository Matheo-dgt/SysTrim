use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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

/// Calcule la taille totale et le nombre de fichiers d'un dossier en parallèle (multi-thread via jwalk).
fn measure_dir_parallel(path: &Path) -> (u64, usize) {
    if !path.exists() {
        return (0, 0);
    }
    let mut total_bytes = 0u64;
    let mut count = 0usize;

    for entry in WalkDir::new(path).skip_hidden(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(meta.len());
                count += 1;
            }
        }
    }

    (total_bytes, count)
}

/// Garde-fou strict : empêche toute suppression accidentelle en dehors des caches connus ou `node_modules`/`target`.
pub fn is_safe_cleanup_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    if s.len() < 8 {
        return false;
    }
    // Interdictions absolues
    if matches!(
        s.trim_end_matches(['\\', '/']),
        "c:" | "c:\\windows" | "c:\\program files" | "c:\\users" | "/" | "/home" | "/usr" | "/etc"
    ) {
        return false;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_lowercase())
        .unwrap_or_default();

    // Autorisé : dossiers de build/dépendances reconnus ou dossiers de cache explicites
    matches!(
        file_name.as_str(),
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
    ) || s.contains("\\cache\\")
        || s.contains("/.cache/")
        || s.contains("\\temp")
}

fn candidate_cache_targets() -> Vec<(String, String, DiskCategory, PathBuf, String)> {
    let mut list = Vec::new();
    let home = dirs::home_dir();
    let cache = dirs::cache_dir();

    #[cfg(target_os = "windows")]
    {
        if let Ok(temp) = std::env::var("TEMP") {
            list.push((
                "win.temp".into(),
                "Fichiers temporaires Windows (%TEMP%)".into(),
                DiskCategory::SystemCache,
                PathBuf::from(temp),
                "Fichiers temporaires créés par les installateurs et applications.".into(),
            ));
        }
        if let Some(local) = dirs::data_local_dir() {
            list.push((
                "win.d3dscache".into(),
                "Cache shaders DirectX (D3DSCache)".into(),
                DiskCategory::GpuShader,
                local.join("D3DSCache"),
                "Shaders compilés DirectX (régénérés automatiquement au lancement des jeux)."
                    .into(),
            ));
            list.push((
                "win.nvidia_dxcache".into(),
                "Cache shaders NVIDIA (DXCache)".into(),
                DiskCategory::GpuShader,
                local.join("NVIDIA").join("DXCache"),
                "Cache de shaders NVIDIA parfois corrompu après mise à jour de pilote.".into(),
            ));
            list.push((
                "win.amd_dxcache".into(),
                "Cache shaders AMD (DxCache)".into(),
                DiskCategory::GpuShader,
                local.join("AMD").join("DxCache"),
                "Cache de shaders AMD régénéré automatiquement.".into(),
            ));
            list.push((
                "win.crashdumps".into(),
                "Dumps de crashs applicatifs (CrashDumps)".into(),
                DiskCategory::SystemCache,
                local.join("CrashDumps"),
                "Anciennes captures mémoire d'applications ayant planté.".into(),
            ));
            list.push((
                "dev.pip_cache".into(),
                "Cache paquets Python (pip)".into(),
                DiskCategory::DevCache,
                local.join("pip").join("cache"),
                "Archives téléchargées par pip (retéléchargées au besoin).".into(),
            ));
            list.push((
                "dev.npm_cache".into(),
                "Cache paquets Node.js (npm-cache)".into(),
                DiskCategory::DevCache,
                local.join("npm-cache"),
                "Archives locales npm réutilisées entre projets.".into(),
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(ref c) = cache {
            list.push((
                "linux.thumbnails".into(),
                "Cache de miniatures (~/.cache/thumbnails)".into(),
                DiskCategory::SystemCache,
                c.join("thumbnails"),
                "Miniatures d'images générées par le gestionnaire de fichiers.".into(),
            ));
            list.push((
                "linux.mesa_shaders".into(),
                "Cache shaders GPU Mesa".into(),
                DiskCategory::GpuShader,
                c.join("mesa_shader_cache"),
                "Shaders graphiques OpenGL/Vulkan régénérés automatiquement.".into(),
            ));
            list.push((
                "linux.pip_cache".into(),
                "Cache paquets Python (pip)".into(),
                DiskCategory::DevCache,
                c.join("pip"),
                "Archives wheel/tarball téléchargées par pip.".into(),
            ));
        }
    }

    // Commun Windows & Linux : cache Cargo
    if let Some(ref h) = home {
        list.push((
            "dev.cargo_cache".into(),
            "Cache crates Rust (.cargo/registry/cache)".into(),
            DiskCategory::DevCache,
            h.join(".cargo").join("registry").join("cache"),
            "Archives .crate téléchargées par Cargo (retéléchargées si nécessaire).".into(),
        ));
    }
    let _ = cache;

    list
}

/// Repère les dossiers `node_modules` et `target` (Rust) inactifs dans les dossiers projets de l'utilisateur.
fn find_stale_dev_folders(stale_days: u64) -> Vec<DiskTarget> {
    let mut roots = Vec::new();
    if let Some(docs) = dirs::document_dir() {
        roots.push(docs);
    }
    if let Some(home) = dirs::home_dir() {
        for name in ["Projects", "Projets", "dev", "workspace", "code"] {
            let p = home.join(name);
            if p.exists() {
                roots.push(p);
            }
        }
    }

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(stale_days * 86_400))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for root in roots {
        for entry in WalkDir::new(&root)
            .max_depth(4)
            .skip_hidden(true)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name != "node_modules" && name != "target" {
                continue;
            }
            let path = entry.path();
            if !seen.insert(path.clone()) {
                continue;
            }
            // Vérifier que c'est bien un projet Node ou Rust (évite les faux positifs)
            let parent = path.parent();
            let valid_project = match (name.as_str(), parent) {
                ("node_modules", Some(p)) => p.join("package.json").exists(),
                ("target", Some(p)) => p.join("Cargo.toml").exists(),
                _ => false,
            };
            if !valid_project {
                continue;
            }

            let is_stale = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(|mtime| mtime <= cutoff)
                .unwrap_or(false);

            // On affiche les dossiers lourds (> 50 Mo) même récents si stale_days == 0, ou les inactifs > 10 Mo
            let (size_bytes, file_count) = measure_dir_parallel(&path);
            let min_size = if is_stale {
                10 * 1024 * 1024
            } else {
                150 * 1024 * 1024
            };
            if size_bytes >= min_size {
                let project_label = parent
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("Projet");
                let status_note = if is_stale {
                    format!("Inactif depuis plus de {stale_days} jours — régénérable via install/build.")
                } else {
                    "Dossier de build/dépendances volumineux — régénérable via install/build."
                        .into()
                };
                found.push(DiskTarget {
                    id: format!("stale.{project_label}.{name}"),
                    name: format!("{project_label} / {name}"),
                    category: DiskCategory::StaleProject,
                    path: path.to_string_lossy().to_string(),
                    size_bytes,
                    file_count,
                    safe_to_clean: true,
                    description: status_note,
                });
            }
        }
    }

    found
}

pub fn scan_disk_caches(include_dev_projects: bool) -> DiskScanReport {
    let start = std::time::Instant::now();
    let mut targets = Vec::new();

    for (id, name, category, path, description) in candidate_cache_targets() {
        if !path.exists() {
            continue;
        }
        let (size_bytes, file_count) = measure_dir_parallel(&path);
        if size_bytes > 0 {
            targets.push(DiskTarget {
                id,
                name,
                category,
                path: path.to_string_lossy().to_string(),
                size_bytes,
                file_count,
                safe_to_clean: is_safe_cleanup_path(&path),
                description,
            });
        }
    }

    if include_dev_projects {
        targets.extend(find_stale_dev_folders(30));
    }

    targets.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let total_reclaimable_bytes = targets.iter().map(|t| t.size_bytes).sum();

    DiskScanReport {
        generated_at: Utc::now(),
        scan_duration_ms: start.elapsed().as_millis(),
        total_reclaimable_bytes,
        targets,
    }
}

/// Nettoie le contenu d'un dossier de cache ou supprime un dossier `node_modules`/`target` vérifié.
pub fn clean_target_path(raw_path: &str) -> Result<CleanResult, String> {
    let path = PathBuf::from(raw_path);
    if !path.exists() {
        return Err("Le dossier n'existe plus.".into());
    }
    if !is_safe_cleanup_path(&path) {
        return Err("Sécurité : ce chemin n'est pas autorisé à la suppression automatique.".into());
    }

    let (before_bytes, _) = measure_dir_parallel(&path);
    let mut removed_entries = 0usize;
    let mut warnings = Vec::new();

    let dir_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    // Pour node_modules ou target, on supprime le dossier complet ; pour les caches système, on vide le contenu
    if dir_name == "node_modules" || dir_name == "target" {
        match fs::remove_dir_all(&path) {
            Ok(()) => removed_entries = 1,
            Err(e) => warnings.push(format!("Certains fichiers sont verrouillés : {e}")),
        }
    } else if let Ok(entries) = fs::read_dir(&path) {
        for entry in entries.flatten() {
            let p = entry.path();
            let res = if p.is_dir() {
                fs::remove_dir_all(&p)
            } else {
                fs::remove_file(&p)
            };
            match res {
                Ok(()) => removed_entries += 1,
                Err(_) => {
                    // Les fichiers ouverts par Windows (%TEMP%) sont ignorés proprement
                    if warnings.len() < 3 {
                        warnings.push(format!(
                            "Ignoré (en cours d'utilisation) : {}",
                            p.file_name().and_then(|n| n.to_str()).unwrap_or("fichier")
                        ));
                    }
                }
            }
        }
    }

    let (after_bytes, _) = measure_dir_parallel(&path);
    let freed_bytes = before_bytes.saturating_sub(after_bytes);

    Ok(CleanResult {
        path: raw_path.to_string(),
        freed_bytes,
        removed_entries,
        warnings,
    })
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
