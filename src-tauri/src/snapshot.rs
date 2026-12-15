use crate::models::{Snapshot, SnapshotEntry};
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("Impossible d'accéder au dossier de snapshots: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erreur de sérialisation JSON du snapshot: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Snapshot introuvable: {0}")]
    NotFound(String),
}

pub struct SnapshotStore {
    dir: PathBuf,
}

impl SnapshotStore {
    pub fn default_store() -> Result<Self, SnapshotError> {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("SysTrim").join("snapshots");
        Self::new(dir)
    }

    pub fn new(dir: PathBuf) -> Result<Self, SnapshotError> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn save(
        &self,
        os: &str,
        label: String,
        entries: Vec<SnapshotEntry>,
    ) -> Result<Snapshot, SnapshotError> {
        let snapshot = Snapshot {
            id: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            os: os.to_string(),
            label,
            entries,
        };

        let path = self.snapshot_path(&snapshot.id);
        let payload = serde_json::to_string_pretty(&snapshot)?;
        // Atomic write via temporary file rename
        let tmp_path = path.with_extension("json.tmp");
        fs::write(&tmp_path, payload)?;
        fs::rename(tmp_path, path)?;

        Ok(snapshot)
    }

    pub fn list(&self) -> Result<Vec<Snapshot>, SnapshotError> {
        let mut snapshots = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let raw = fs::read_to_string(&path)?;
                if let Ok(snap) = serde_json::from_str::<Snapshot>(&raw) {
                    snapshots.push(snap);
                }
            }
        }
        snapshots.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(snapshots)
    }

    pub fn get(&self, id: &str) -> Result<Snapshot, SnapshotError> {
        let path = self.snapshot_path(id);
        if !path.exists() {
            return Err(SnapshotError::NotFound(id.to_string()));
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn snapshot_path(&self, id: &str) -> PathBuf {
        let sanitized: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        Path::new(&self.dir).join(format!("{sanitized}.json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ActionSpec;
    use tempfile::tempdir;

    #[test]
    fn saves_and_loads_snapshot_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let store = SnapshotStore::new(dir.path().to_path_buf()).expect("store");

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

        let created = store
            .save("windows", "Test snapshot".into(), vec![entry])
            .expect("save");
        let loaded = store.get(&created.id).expect("get");
        assert_eq!(loaded.id, created.id);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].previous_state, "auto");
    }
}
