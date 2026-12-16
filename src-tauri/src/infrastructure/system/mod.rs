pub mod disk_walker;
pub mod hardware_probe;
pub mod log_collector;
pub mod performance_profiler;
pub mod security_scanner;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

use crate::domain::ports::SystemBackendPort;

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

pub fn current_backend() -> Box<dyn SystemBackendPort> {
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
impl SystemBackendPort for UnsupportedBackend {
    fn is_elevated(&self) -> bool {
        false
    }
    fn read_state(
        &self,
        _action: &crate::domain::optimization::ActionSpec,
    ) -> Result<String, crate::domain::ports::PlatformError> {
        Err(crate::domain::ports::PlatformError::UnsupportedAction)
    }
    fn apply_action(
        &self,
        _action: &crate::domain::optimization::ActionSpec,
    ) -> Result<(), crate::domain::ports::PlatformError> {
        Err(crate::domain::ports::PlatformError::UnsupportedAction)
    }
    fn revert_entry(
        &self,
        _entry: &crate::domain::optimization::SnapshotEntry,
    ) -> Result<(), crate::domain::ports::PlatformError> {
        Err(crate::domain::ports::PlatformError::UnsupportedAction)
    }
}
