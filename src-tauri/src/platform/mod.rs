use crate::models::{ActionSpec, SnapshotEntry};
use thiserror::Error;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Action non supportée sur cet OS")]
    UnsupportedAction,
    #[error("Échec d'exécution système : {0}")]
    CommandFailed(String),
    #[error("Erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
}

pub trait SystemBackend: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn read_state(&self, action: &ActionSpec) -> Result<String, PlatformError>;
    fn apply_action(&self, action: &ActionSpec) -> Result<(), PlatformError>;
    fn revert_entry(&self, entry: &SnapshotEntry) -> Result<(), PlatformError>;
}

pub fn current_os_family() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        "unsupported"
    }
}

pub fn current_backend() -> Box<dyn SystemBackend> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsBackend)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxBackend)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Box::new(UnsupportedBackend)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
struct UnsupportedBackend;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
impl SystemBackend for UnsupportedBackend {
    fn is_elevated(&self) -> bool {
        false
    }

    fn read_state(&self, _action: &ActionSpec) -> Result<String, PlatformError> {
        Err(PlatformError::UnsupportedAction)
    }

    fn apply_action(&self, _action: &ActionSpec) -> Result<(), PlatformError> {
        Err(PlatformError::UnsupportedAction)
    }

    fn revert_entry(&self, _entry: &SnapshotEntry) -> Result<(), PlatformError> {
        Err(PlatformError::UnsupportedAction)
    }
}
