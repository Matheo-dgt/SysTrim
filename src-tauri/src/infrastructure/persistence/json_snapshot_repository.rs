use crate::domain::optimization::{Snapshot, SnapshotEntry};
use crate::domain::ports::SnapshotRepositoryPort;
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct JsonSnapshotRepository {
    dir: PathBuf,
}

impl JsonSnapshotRepository {
    pub fn default_repo() -> Result<Self, String> {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::new(base.join("SysTrim").join("snapshots"))
    }

    pub fn new(dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Impossible de créer le dossier snapshots : {e}"))?;
        Ok(Self { dir })
    }

    fn snapshot_path(&self, id: &str) -> PathBuf {
        let sanitized: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        Path::new(&self.dir).join(format!("{sanitized}.json"))
    }
}

impl SnapshotRepositoryPort for JsonSnapshotRepository {
    fn save(
        &self,
        os: &str,
        label: String,
        entries: Vec<SnapshotEntry>,
    ) -> Result<Snapshot, String> {
        let snapshot = Snapshot {
            id: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            os: os.to_string(),
            label,
            entries,
        };

        let path = self.snapshot_path(&snapshot.id);
        let payload = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
        let tmp_path = path.with_extension("json.tmp");
        fs::write(&tmp_path, payload).map_err(|e| e.to_string())?;
        fs::rename(tmp_path, path).map_err(|e| e.to_string())?;

        Ok(snapshot)
    }

    fn list(&self) -> Result<Vec<Snapshot>, String> {
        let mut snapshots = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(snap) = serde_json::from_str::<Snapshot>(&raw) {
                    snapshots.push(snap);
                }
            }
        }
        snapshots.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(snapshots)
    }

    fn get(&self, id: &str) -> Result<Snapshot, String> {
        let path = self.snapshot_path(id);
        if !path.exists() {
            return Err(format!("Snapshot introuvable : {id}"));
        }
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::optimization::ActionSpec;
    use tempfile::tempdir;

    #[test]
    fn saves_and_loads_snapshot_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let repo = JsonSnapshotRepository::new(dir.path().to_path_buf()).expect("repo");

        let entry = SnapshotEntry {
            rule_id: "win.telemetry.diagtrack".into(),
            rule_name: "DiagTrack".into(),
            action: ActionSpec::Service {
                target: "DiagTrack".into(),
                desired_state: "disabled".into(),
            },
            previous_state: "auto".into(),
            applied_state: "disabled".into(),
        };

        let created = repo
            .save("windows", "Test snapshot".into(), vec![entry])
            .expect("save");
        let loaded = repo.get(&created.id).expect("get");
        assert_eq!(loaded.id, created.id);
        assert_eq!(loaded.entries.len(), 1);
    }
}
