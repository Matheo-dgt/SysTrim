use crate::domain::disk::{
    is_safe_cleanup_path, CleanResult, DiskCategory, DiskScanReport, DiskTarget,
};
use chrono::Utc;
use jwalk::WalkDir;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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
                "Shaders compilés DirectX (régénérés automatiquement).".into(),
            ));
            list.push((
                "win.nvidia_dxcache".into(),
                "Cache shaders NVIDIA (DXCache)".into(),
                DiskCategory::GpuShader,
                local.join("NVIDIA").join("DXCache"),
                "Cache de shaders NVIDIA régénéré au lancement des jeux.".into(),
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
                "Archives téléchargées par pip.".into(),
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
            "Shaders OpenGL/Vulkan régénérés automatiquement.".into(),
        ));
        list.push((
            "linux.pip_cache".into(),
            "Cache paquets Python (pip)".into(),
            DiskCategory::DevCache,
            c.join("pip"),
            "Archives wheel/tarball téléchargées par pip.".into(),
        ));
    }

    if let Some(ref h) = home {
        list.push((
            "dev.cargo_cache".into(),
            "Cache crates Rust (.cargo/registry/cache)".into(),
            DiskCategory::DevCache,
            h.join(".cargo").join("registry").join("cache"),
            "Archives .crate téléchargées par Cargo.".into(),
        ));
    }
    let _ = cache;
    list
}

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
                found.push(DiskTarget {
                    id: format!("stale.{project_label}.{name}"),
                    name: format!("{project_label} / {name}"),
                    category: DiskCategory::StaleProject,
                    path: path.to_string_lossy().to_string(),
                    size_bytes,
                    file_count,
                    safe_to_clean: true,
                    description: if is_stale {
                        format!(
                            "Inactif depuis plus de {stale_days} jours — régénérable via install/build."
                        )
                    } else {
                        "Dossier de build/dépendances volumineux — régénérable via install/build."
                            .into()
                    },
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

pub fn clean_target_path(raw_path: &str) -> Result<CleanResult, String> {
    let path = PathBuf::from(raw_path);
    if !is_safe_cleanup_path(&path) {
        return Err("Sécurité : ce chemin n'est pas autorisé à la suppression automatique.".into());
    }
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| "Le dossier n'existe plus ou est inaccessible.".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Sécurité : les liens symboliques et fichiers isolés ne sont pas supprimés automatiquement.".into());
    }

    let canonical = fs::canonicalize(&path)
        .map_err(|e| format!("Impossible de résoudre le chemin réel : {e}"))?;
    if !is_safe_cleanup_path(&canonical) {
        return Err("Sécurité : le chemin résolu sort de la liste autorisée.".into());
    }

    let dir_name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    // Double contrôle projet pour node_modules / target, et liste blanche stricte pour les autres caches
    if dir_name == "node_modules" {
        if !canonical
            .parent()
            .map(|p| p.join("package.json").exists())
            .unwrap_or(false)
        {
            return Err(
                "Sécurité : suppression de node_modules refusée sans fichier package.json adjacent."
                    .into(),
            );
        }
    } else if dir_name == "target" {
        if !canonical
            .parent()
            .map(|p| p.join("Cargo.toml").exists())
            .unwrap_or(false)
        {
            return Err(
                "Sécurité : suppression de target refusée sans fichier Cargo.toml adjacent.".into(),
            );
        }
    } else {
        // Pour tout autre dossier (Temp, Cache, Shaders...), exiger qu'il corresponde exactement
        // à l'un des emplacements système/dev officiels recensés par candidate_cache_targets().
        let is_known_cache = candidate_cache_targets()
            .into_iter()
            .filter_map(|(_, _, _, p, _)| fs::canonicalize(p).ok())
            .any(|allowed| allowed == canonical);
        if !is_known_cache {
            return Err(
                "Sécurité : seul le nettoyage des caches système/dev officiels reconnus est autorisé (protection contre la suppression d'un dossier utilisateur nommé Temp/Cache)."
                    .into(),
            );
        }
    }

    let (before_bytes, _) = measure_dir_parallel(&canonical);
    let mut removed_entries = 0usize;
    let mut warnings = Vec::new();

    if dir_name == "node_modules" || dir_name == "target" {
        match fs::remove_dir_all(&canonical) {
            Ok(()) => removed_entries = 1,
            Err(e) => warnings.push(format!("Certains fichiers sont verrouillés : {e}")),
        }
    } else if let Ok(entries) = fs::read_dir(&canonical) {
        for entry in entries.flatten() {
            let p = entry.path();
            // Ne jamais suivre ni supprimer récursivement un lien symbolique / jonction
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let res = if ft.is_dir() {
                fs::remove_dir_all(&p)
            } else {
                fs::remove_file(&p)
            };
            match res {
                Ok(()) => removed_entries += 1,
                Err(_) if warnings.len() < 3 => warnings.push(format!(
                    "Ignoré (en cours d'utilisation) : {}",
                    p.file_name().and_then(|n| n.to_str()).unwrap_or("fichier")
                )),
                Err(_) => {}
            }
        }
    }

    let (after_bytes, _) = measure_dir_parallel(&canonical);
    Ok(CleanResult {
        path: raw_path.to_string(),
        freed_bytes: before_bytes.saturating_sub(after_bytes),
        removed_entries,
        warnings,
    })
}
