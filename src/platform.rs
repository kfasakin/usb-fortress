use crate::models::{
    DriveInfo, OsLockOutcome, PeVersionMetadata, RunningProcessInfo, SignatureStatus,
};
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use crate::win_ffi as os_impl;

#[cfg(target_os = "linux")]
use crate::linux_os as os_impl;

pub fn enumerate_drives(isolated_mounts: &[String]) -> Vec<DriveInfo> {
    os_impl::enumerate_drives(isolated_mounts)
}

pub fn apply_os_volume_lock(mount_id: &str) -> OsLockOutcome {
    os_impl::apply_os_volume_lock(mount_id)
}

pub fn remove_os_volume_lock(mount_id: &str) {
    os_impl::remove_os_volume_lock(mount_id)
}

pub fn cleanup_all_os_locks() {
    os_impl::cleanup_all_os_locks()
}

pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    os_impl::list_running_processes()
}

pub fn suspend_and_terminate_process(pid: u32) -> Result<(), String> {
    os_impl::suspend_and_terminate_process(pid)
}

pub fn verify_authenticode(path: &Path) -> SignatureStatus {
    os_impl::verify_authenticode(path)
}

pub fn extract_version_info(path: &Path) -> Option<PeVersionMetadata> {
    os_impl::extract_version_info(path)
}

pub fn is_hidden_or_system(path: &Path) -> bool {
    os_impl::is_hidden_or_system(path)
}

pub fn clear_hidden_system_readonly_attributes(path: &Path) -> bool {
    os_impl::clear_hidden_system_readonly_attributes(path)
}

pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    os_impl::atomic_replace_file(src, dst)
}

#[cfg(target_os = "linux")]
pub fn strip_execute_bits(path: &Path) -> bool {
    os_impl::strip_execute_bits(path)
}

#[cfg(not(target_os = "linux"))]
pub fn strip_execute_bits(_path: &Path) -> bool {
    true
}

pub fn list_alternate_data_streams(path: &Path) -> Vec<(String, u64)> {
    os_impl::list_alternate_data_streams(path)
}

pub fn remove_alternate_data_stream(path: &Path, stream_raw_name: &str) -> bool {
    os_impl::remove_alternate_data_stream(path, stream_raw_name)
}

#[cfg(target_os = "linux")]
pub fn run_av_diagnostic_scan(path: &Path) -> Option<String> {
    os_impl::run_av_diagnostic_scan(path)
}

#[cfg(target_os = "windows")]
pub fn run_av_diagnostic_scan(path: &Path) -> Option<String> {
    crate::analyzer::run_defender_diagnostic_scan(path)
}

pub fn is_trusted_local_donor(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        verify_authenticode(path) == SignatureStatus::ValidSigned
    }
    #[cfg(target_os = "linux")]
    {
        os_impl::is_trusted_local_donor(path)
    }
}

pub fn trusted_local_donor_dirs() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &[r"C:\Program Files", r"C:\Program Files (x86)"]
    }
    #[cfg(target_os = "linux")]
    {
        &["/usr/bin", "/bin", "/usr/local/bin", "/usr/lib"]
    }
}

/// Normalizes a user-supplied drive or mount specification into the canonical `mount_id`.
/// - Windows: `"e"`, `"E:"`, `"E:\\"` -> `"E:\\"`
/// - Linux: `"/media/user/USB/"` -> `"/media/user/USB"`, `"/"` -> `"/"`
pub fn normalize_mount_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Identifiant de volume vide.".to_string());
    }

    // Windows drive letter detection (also works in cross-platform unit tests!)
    let bytes = trimmed.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return Ok(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || (bytes.len() == 3 && (bytes[2] == b'\\' || bytes[2] == b'/')) {
            return Ok(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
        }
    }

    if trimmed.starts_with('/') {
        let stripped = trimmed.trim_end_matches('/');
        return Ok(if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        });
    }

    Ok(trimmed.to_string())
}

pub fn is_protected_system_mount(mount_id: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        let sys_drive = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or('C')
            .to_ascii_uppercase();
        let sys_root = format!("{sys_drive}:\\");
        mount_id.eq_ignore_ascii_case(&sys_root)
    }
    #[cfg(target_os = "linux")]
    {
        matches!(
            mount_id,
            "/" | "/boot" | "/boot/efi" | "/home" | "/usr" | "/var" | "/opt" | "/tmp" | "/snap"
        ) || mount_id.starts_with("/boot/")
            || mount_id.starts_with("/usr/")
            || mount_id.starts_with("/var/")
    }
}

pub fn open_in_file_manager(dir: &Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("explorer.exe").arg(dir).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(dir).spawn();
    }
}

pub fn av_engine_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Diagnostic Defender"
    }
    #[cfg(target_os = "linux")]
    {
        "Diagnostic ClamAV"
    }
}

pub fn default_scan_hint() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "E:\\"
    }
    #[cfg(target_os = "linux")]
    {
        "/media"
    }
}
