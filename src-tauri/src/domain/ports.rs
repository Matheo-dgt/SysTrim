use crate::domain::optimization::{ActionSpec, Rule, Snapshot, SnapshotEntry};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Action non supportée sur cet OS")]
    UnsupportedAction,
    #[error("Échec d'exécution système : {0}")]
    CommandFailed(String),
    #[error("Erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
}

/// Port piloté (Driven Port) : abstraction des opérations bas niveau de l'OS.
pub trait SystemBackendPort: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn read_state(&self, action: &ActionSpec) -> Result<String, PlatformError>;
    fn apply_action(&self, action: &ActionSpec) -> Result<(), PlatformError>;
    fn revert_entry(&self, entry: &SnapshotEntry) -> Result<(), PlatformError>;
}

/// Port piloté : accès au catalogue déclaratif de règles d'optimisation.
pub trait RuleCatalogPort: Send + Sync {
    fn load_for_os(&self, os_family: &str) -> Result<Vec<Rule>, String>;
}

/// Port piloté : persistance des snapshots pour le rollback.
pub trait SnapshotRepositoryPort: Send + Sync {
    fn save(
        &self,
        os: &str,
        label: String,
        entries: Vec<SnapshotEntry>,
    ) -> Result<Snapshot, String>;
    fn list(&self) -> Result<Vec<Snapshot>, String>;
    fn get(&self, id: &str) -> Result<Snapshot, String>;
}
